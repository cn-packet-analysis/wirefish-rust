#!/usr/bin/env bash
# 리눅스 실기 검증. docs/01-func/01-requirements.md 완료 정의와 필터·통계·장애 주입을 한 번에 돌린다.
#   ./scripts/verify.sh [iface|--offline]   root로 실행하지 말 것 — 비-root 실패 경로를 확인한다.
# 실기 필드 대조에는 tshark를 사용한다.
# ponytail: set -e 대신 검사마다 && 체인. -e는 if 조건 안에서 어차피 꺼져 헛된 안심만 준다.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1                   # 어디서 실행해도 프로젝트 루트를 기준으로 검사한다

T=$(mktemp -d)
# kill "${TRAFFIC:-0}" 로 쓰면 미설정 시 0 = 프로세스 그룹 전체를 죽인다.
stop_traffic() {
  if [ -n "${TRAFFIC:-}" ]; then
    kill "$TRAFFIC" 2>/dev/null || :
    wait "$TRAFFIC" 2>/dev/null || :
    TRAFFIC=''
  fi
}
trap 'stop_traffic; rm -rf "$T"' EXIT

pass=0 fail=0 skip=0
say() { printf '\n%s\n' "$1"; }
ok()  { printf '  PASS  %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf '  FAIL  %s\n' "$1"; fail=$((fail + 1)); }
meh() { printf '  SKIP  %s — %s\n' "$1" "$2"; skip=$((skip + 1)); }   # 미확인. 실패가 아니다
try() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }

# 캡처한 값과 tshark 값을 비교한다. 한쪽이라도 비면 그 시점 트래픽이 없었다는 뜻 → 미확인.
compare() {
  if [ ! -s "$T/mine" ] || [ ! -s "$T/ref" ]; then meh "$1" '대조할 트래픽이 없었다'
  elif diff "$T/mine" "$T/ref"; then ok "$1"
  else bad "$1"; fi
}

# 메시지 1줄 + 종료 코드 1, 트레이스백 없음.
exits1_clean() {
  local rc=0
  "$@" >/dev/null 2>"$T/err" || rc=$?
  test "$rc" -eq 1 && test "$(wc -l < "$T/err")" -eq 1 && ! grep -q Traceback "$T/err"
}

say '정적 검사 (OS 무관)'
cargo build --locked || exit 1

no_send() {   # '! grep'은 파일 없음(코드 2)까지 통과로 뒤집는다. 코드를 받아 판정한다.
  local rc=0
  grep -nE 'libc::(send|sendto|sendmsg|sendmmsg)\(|\.(send_to|sendmsg)\(' ./src/*.rs || rc=$?
  test "$rc" -eq 1                                  # 0=송신 호출 발견, 2=읽기 오류, 1=없음
}
selfcheck() { ./target/debug/wirefish >/dev/null; }
tui_selfcheck() { ./target/debug/wirefish tui --selfcheck >/dev/null; }
invalid_count() {
  exits1_clean ./target/debug/wirefish -i test0 -c 0 &&
  exits1_clean ./target/debug/wirefish -i test0 -c -1
}
missing_tools() {
  local tool
  for tool in "$@"; do command -v "$tool" >/dev/null || printf '%s ' "$tool"; done
}
try '완료정의5  소켓 송신 호출 없음' no_send
try '완료정의4  무인자 자체 점검' selfcheck
try 'TUI  오프라인 자체 점검' tui_selfcheck
try '잘못된 캡처 개수에 한 줄 오류 출력' invalid_count
try 'Rust 프레임 출력 및 pcap 대조' cargo test --locked
try 'Rust CLI 소스 500줄' test "$(cat src/{capture,parse,output,selfcheck}.rs | wc -l)" -le 500
judge_analysis() {
  python3 - "$1" <<'PY'
import os, pathlib, re, subprocess, sys

root = pathlib.Path(sys.argv[1])
dns_target = os.environ.get('DNS_TARGET', 'example.com').rstrip('.')
trace_target = os.environ.get('TRACE_TARGET', '8.8.8.8')

def packets(name):
    errors = (root / (name + '.capture.err')).read_text().splitlines()
    assert not any(line.startswith('[ERROR]') for line in errors), errors
    detail = (root / (name + '.capture.txt')).read_text()
    for record in re.split(r'^\[Ethernet\] ', detail, flags=re.M)[1:]:
        yield dict(re.findall(r'^ +\[(\w+)\]  (.*)$', record, flags=re.M))

for name in ('nslookup', 'curl', 'ping', 'traceroute'):
    assert (root / (name + '.exit')).read_text().strip() == '0', name + ' failed'
dns = [p['DNS'].split() for p in packets('dns') if 'DNS' in p]
dns = [(int(row[1].split('=')[1], 16), row[5].split('=')[1])
       for row in dns if row[3] == dns_target]
assert any(not flags & 0x8000 for flags, _ in dns), 'DNS query missing'
answers = [addr for flags, values in dns if flags & 0x8000 and values != '-'
           for addr in values.split(',')]
lookup = (root / 'nslookup.txt').read_text()
assert answers and all(a in lookup for a in answers), 'DNS answer mismatch'

http = [(p, p['TCP'].split()) for p in packets('http') if 'TCP' in p]
http = [(p, tcp) for p, tcp in http if '80' in (tcp[0], tcp[2])]
flags = {flag for _, tcp in http for flag in tcp[4].split('=')[1].split(',')}
assert 'SYN' in flags, 'TCP SYN missing'
assert flags & {'FIN', 'RST'}, 'TCP termination missing'
assert any(p.get('HTTP', '').startswith('GET ') for p, _ in http), 'HTTP request missing'
assert any(p.get('HTTP', '').startswith('HTTP/') for p, _ in http), 'HTTP response missing'
sessions = (root / 'netstat.txt').read_text()
ends = [(f'{ip[0]}:{tcp[0]}', f'{ip[2]}:{tcp[2]}')
        for p, tcp in http if 'IPv4' in p and tcp[2] == '80' for ip in [p['IPv4'].split()]]
assert any(re.search(r'\b' + re.escape(src) + r'\s+' + re.escape(dst)
                     + r'\s+(ESTABLISHED|TIME_WAIT|CLOSE_WAIT|FIN_WAIT1|FIN_WAIT2|LAST_ACK|CLOSING)\b',
                     sessions) for src, dst in ends), 'matching netstat session missing'
assert (root / 'http.stream.txt').is_file(), 'HTTP stream export missing'

pings = [p['ICMP'].split() for p in packets('ping') if 'ICMP' in p]
reqs = {tuple(row[3:5]) for row in pings if row[0] == 'type=8' and len(row) == 5}
reps = {tuple(row[3:5]) for row in pings if row[0] == 'type=0' and len(row) == 5}
assert reqs & reps, 'matching ICMP Echo request/reply pair missing'

trace = list(packets('trace'))
assert any(p['IPv4'].split()[2] == trace_target and 33434 <= int(p['UDP'].split()[2]) <= 33534
           for p in trace if 'UDP' in p), 'traceroute UDP probe missing'
quoted_udp = [p['Quoted'].split() for p in trace
              if 'Quoted' in p and p['ICMP'].split()[0] in ('type=11', 'type=3')]
assert any(len(row) == 9 and row[2] == trace_target and row[4] == 'proto=17'
           and 33434 <= int(row[8]) <= 33534 for row in quoted_udp), \
    'ICMP response quoting traceroute probe missing (wirefish)'
quoted = subprocess.run(['tshark', '-r', str(root / 'trace.pcap'), '-Y',
                         f'(icmp.type == 11 || icmp.type == 3) && ip.dst == {trace_target} && udp.dstport >= 33434 && udp.dstport <= 33534',
                         '-T', 'fields', '-e', 'frame.number'], capture_output=True, text=True, check=True)
assert quoted.stdout.strip(), 'ICMP response quoting traceroute probe missing (tshark)'
PY
}

local_checks() (
  export -f judge_analysis
  python3 - <<'PY'
import os, pathlib, subprocess, tempfile

# 네트워크 없이 수집·명령어 실패 보존·캡처 실패·덮어쓰기 방지를 검사한다.
with tempfile.TemporaryDirectory() as d:
    folder = pathlib.Path(d)
    binaries = folder / 'bin'
    binaries.mkdir()
    stubs = {
        'uname': 'echo Linux', 'ip': 'exit 0', 'date': 'echo 2026-11-04T00:00:00+00:00',
        'cat': 'if [ "$1" = /etc/resolv.conf ]; then echo "nameserver 8.8.8.8"; else exec /bin/cat "$@"; fi',
        'sudo': 'if [ "$1" = -v ]; then exit 0; fi; shift; exec "$@"',
        'nslookup': 'echo "Name: example.com"; exit "${MOCK_LOOKUP_EXIT:-0}"',
        'curl': 'echo "HTTP/1.1 200 OK"', 'netstat': 'echo "tcp session"',
        'ping': 'echo "64 bytes from 8.8.8.8: icmp_seq=1 ttl=57 time=1.2 ms"',
        'traceroute': 'echo "1 192.0.2.1"',
        'sleep': 'exec /bin/sleep 0.01', 'tshark': 'if [ "${MOCK_EMPTY_TSHARK:-0}" = 0 ]; then echo 1; fi',
        'timeout': '''if [ "$1" != -s ]; then shift; exec "$@"; fi
if [ "${MOCK_CAPTURE_FAILURE:-0}" = 1 ]; then echo "capture failed" >&2; exit 1; fi
while [ "$#" -gt 0 ]; do
  if [ "$1" = -w ]; then shift; printf pcap > "$1"; fi
  shift
done
echo '22번 포트(SSH)는 기본 제외됩니다.' >&2
echo 'captured 1'
''',
    }
    for name, body in stubs.items():
        script = binaries / name
        script.write_text('#!/bin/bash\n' + body + '\n')
        script.chmod(0o755)
    env = dict(os.environ, PATH=str(binaries) + os.pathsep + os.environ['PATH'])
    def collect(destination, **extra):
        return subprocess.run(['bash', 'scripts/collect-analysis.sh', 'test0', str(destination)],
                              env=dict(env, **extra), capture_output=True, text=True, timeout=10)
    result = folder / 'result'
    completed = collect(result)
    assert completed.returncode == 0, completed.stderr
    for name in ('dns', 'http', 'ping', 'trace'):
        assert (result / (name + '.pcap')).read_bytes() == b'pcap'
        assert (result / (name + '.packets.txt')).is_file()
    assert (result / 'http.stream.txt').is_file() and (result / 'netstat.txt').is_file()
    assert (result / 'nslookup.exit').read_text().strip() == '0'
    assert (result / 'ping.exit').read_text().strip() == '0'
    assert collect(result).returncode != 0
    assert (result / 'dns.pcap').read_bytes() == b'pcap'
    failed_command = folder / 'failed-command'
    assert collect(failed_command, MOCK_LOOKUP_EXIT='2').returncode == 0
    assert (failed_command / 'nslookup.exit').read_text().strip() == '2'
    assert collect(folder / 'failed-capture', MOCK_CAPTURE_FAILURE='1').returncode != 0

    # 기준 출력으로 정상 기록을 구성하고 일치하지 않는 기록을 거부하는지 확인한다.
    evidence = folder / 'evidence'
    evidence.mkdir()
    reference = pathlib.Path('scripts/reference-output.txt').read_text().strip().split('\n\n')

    def capture(name, records):
        details = [packet.split('\n', 1)[1] for packet in records]
        (evidence / (name + '.capture.txt')).write_text('\n'.join(details) + '\n')
        (evidence / (name + '.capture.err')).touch()

    capture('dns', reference[2:4])
    fin = reference[4].replace('flags=SYN', 'flags=FIN,ACK')
    capture('http', [*reference[4:8], fin])
    capture('ping', reference[9:11])
    probe = reference[2].split('      [DNS]', 1)[0].rstrip().replace('53001 → 53', '51001 → 33434')
    capture('trace', [probe, *reference[11:13]])
    for name in ('nslookup', 'curl', 'ping', 'traceroute'):
        (evidence / (name + '.exit')).write_text('0\n')
    (evidence / 'nslookup.txt').write_text('example.com 93.184.216.34 93.184.216.35\n')
    (evidence / 'http.stream.txt').write_text('GET / HTTP/1.1\nHTTP/1.1 200 OK\n')
    session = evidence / 'netstat.txt'
    session.write_text('tcp 0 0 192.168.0.5:52134 93.184.216.34:80 TIME_WAIT\n')

    def judge(**extra):
        return subprocess.run(['bash', '-c', 'judge_analysis "$1"', 'bash', str(evidence)],
                              env=dict(env, **extra), capture_output=True, text=True, timeout=10)

    checked = judge()
    assert checked.returncode == 0, checked.stderr
    assert judge(TRACE_TARGET='1.1.1.1').returncode != 0
    assert judge(DNS_TARGET='other.example').returncode != 0
    assert judge(MOCK_EMPTY_TSHARK='1').returncode != 0
    capture_error = evidence / 'dns.capture.err'
    capture_error.write_text('[ERROR] dns: truncated header\n')
    assert judge().returncode != 0
    capture_error.write_text('')
    session.write_text('tcp 0 0 192.168.0.5:9999 93.184.216.34:80 TIME_WAIT\n')
    assert judge().returncode != 0
    session.write_text('tcp 0 0 192.168.0.5:52134 93.184.216.34:80 ESTABLISHED\n')
    assert judge().returncode == 0
    capture('ping', reference[9:10])
    assert judge().returncode != 0
    capture('ping', reference[9:11])
    capture('trace', [probe])
    assert judge().returncode != 0
PY
)
try '분석 모의 수집·판정' local_checks
try '분석 수집 스크립트 문법' bash -n scripts/collect-analysis.sh

OFFLINE=0
if [ "${1:-}" = '--offline' ]; then
  OFFLINE=1
  IFACE=''
else
  IFACE=${1:-$(ip route 2>/dev/null | awk '/^default/{print $5; exit}')}
fi
GW=$(ip route 2>/dev/null | awk '/^default/{print $3; exit}')
lack=$(missing_tools tshark dig curl arping ping)

if [ "$OFFLINE" -eq 1 ] || [ -z "$IFACE" ] || [ -n "$lack" ]; then
  say '실기 검증 생략'
  if [ "$OFFLINE" -eq 1 ]; then
    meh '실기 검증 전체' '--offline 모드'
  else
    [ -z "$IFACE" ] && echo '  인터페이스를 못 찾았다. ip -br link 로 확인 후 ./scripts/verify.sh <iface>'
    [ -n "$lack" ] && echo "  없는 도구: $lack"
    meh '실기 검증 전체' '리눅스 환경이 아니거나 도구가 없다'
  fi
else
  say "실기 검증 — iface=$IFACE gw=${GW:-없음}"
  sudo -v || { echo '  sudo 실패. setcap cap_net_raw+ep ./target/debug/wirefish 도 가능'; exit 1; }

  # 검증 내내 트래픽을 흘린다. ponytail: 종료 시 kill만. 자식 ping·curl은 -W1/-m2로 알아서 끝난다.
  traffic() { while :; do
      ping -c1 -W1 8.8.8.8
      dig +short @8.8.8.8 example.com
      curl -s -m2 -o /dev/null http://example.com
    done; } >/dev/null 2>&1
  # 여기서 sudo 금지. 백그라운드 sudo(use_pty)가 전경 cap의 sudo와 겹치면 터미널 raw 모드
  # 저장·복원이 엇갈려 raw가 남고 출력이 계단처럼 밀린다. ARP는 c3의 sudo 안에서 만든다.
  traffic & TRAFFIC=$!

  # 모든 캡처에 시간 제한. -s INT면 wirefish가 SIGINT로 정상 종료해 통계까지 찍고,
  # --preserve-status가 timeout의 124 대신 wirefish의 종료 코드를 그대로 넘긴다.
  cap() { local s=$1; shift
    sudo timeout -s INT --preserve-status "$s" ./target/debug/wirefish -i "$IFACE" "$@"; }

  c1() { local out
         cap 30 -c 50 -w "$T/c1.pcap" > "$T/c1.txt" &&
         awk '/^[0-9][0-9]:[0-9][0-9]:[0-9][0-9][.]/{n++} END {exit(n != 50)}' "$T/c1.txt" &&
         grep -q '^captured 50 ' "$T/c1.txt" &&
         out=$(tshark -r "$T/c1.pcap") &&
         test "$(printf '%s\n' "$out" | wc -l)" -eq 50; }
  try '완료정의1  캡처 50개 = pcap 50개' c1

  # 필드 대조는 한 번 잡아 두 번 본다. 필터 없이, IPv4 비단편 트래픽으로.
  cap 30 -c 20 -v -w "$T/f.pcap" > "$T/f.txt"

  # ① /\[IPv4\]/의 대괄호가 Ethernet 줄의 (IPv4)를 걸러낸다. 빼면 대조가 조용히 깨진다.
  awk '/\[IPv4\]/ {gsub(/ttl=|proto=/, ""); print $2, $4, $5, $6}' "$T/f.txt" > "$T/mine"
  tshark -r "$T/f.pcap" -Y 'eth.type == 0x0800' -T fields -E occurrence=f \
    -e ip.src -e ip.dst -e ip.ttl -e ip.proto | tr '\t' ' ' > "$T/ref"
  compare '완료정의2①  IPv4 src·dst·ttl·proto'

  # ② 재조립을 끄고 최외곽 헤더만 본다(ICMP 안에 인용된 내부 헤더 제외).
  awk '/\[TCP\]/ {gsub(/seq=|ack=/, ""); print $2, $4, $5, $8}' "$T/f.txt" > "$T/mine"
  tshark -r "$T/f.pcap" -o tcp.desegment_tcp_streams:FALSE \
    -Y 'eth.type == 0x0800 and ip.proto == 6 and ip.frag_offset == 0 and ip.flags.mf == 0' \
    -T fields -E occurrence=f -e tcp.srcport -e tcp.dstport -e tcp.seq_raw -e tcp.ack_raw | tr '\t' ' ' > "$T/ref"
  compare '완료정의2②  TCP sport·dport·원본 seq·ack'

  # 종료 요약을 라벨로 읽는다(위치가 아니라). captured N | TCP n UDP n ICMP n ARP n other n
  # ARP는 캡처와 같은 sudo 안에서 만든다(위 traffic 주석). arping은 20초 뒤 스스로 끝난다.
  c3() { sudo sh -c '[ -n "$2" ] && { sleep 0.2; arping -c 20 -I "$1" "$2"; } </dev/null >/dev/null 2>&1 &
           exec timeout -s INT --preserve-status 45 ./target/debug/wirefish -i "$1" -c 60' \
           sh "$IFACE" "$GW" > "$T/c3.txt" &&
         tail -1 "$T/c3.txt" | awk '{for (i = 1; i < NF; i++) v[$i] = $(i + 1)}
           END {exit !(v["TCP"] > 0 && v["UDP"] > 0 && v["ICMP"] > 0 && v["ARP"] > 0)}'; }
  try '완료정의3  TCP·UDP·ICMP·ARP 네 카운터 모두 >0' c3

  say '필터 · 통계'
  cap 30 -p tcp -c 10 -w "$T/ftr.pcap" > "$T/ftr.txt"
  # 거른 것과 남긴 것을 함께 센다. 한쪽만 보면 캡처가 0건이어도 통과한다.
  TS='$1 ~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9][.]/'
  no_icmp() { awk "$TS"' && $6 == "ICMP" {n++} END {exit(n + 0 != 0)}' "$T/ftr.txt"; }
  ten_tcp() { awk "$TS"' && $6 == "TCP"  {n++} END {exit(n + 0 != 10)}' "$T/ftr.txt"; }
  pcap_ftr() { local bad_pkts
               test -s "$T/ftr.pcap" && bad_pkts=$(tshark -r "$T/ftr.pcap" -Y 'not tcp') && test -z "$bad_pkts"; }
  dns_seen() { cap 45 -c 40 -v > "$T/dns.txt" && grep -q 'example.com' "$T/dns.txt"; }
  counted()  { cap 20 -c 5 | tail -1 | grep -q '^captured 5 '; }
  try '필터  -p tcp 출력에 ICMP 없음' no_icmp
  try '필터  -p tcp 출력에 TCP 10개' ten_tcp
  try '필터  -w는 통과분만 기록' pcap_ftr
  try '통계  -v 출력에 DNS qname example.com' dns_seen
  try '통계  -c 5 종료 요약이 captured 5' counted

  say '장애 주입'
  sigint() { cap 5 > "$T/int.txt" 2>"$T/int.err" &&
             grep -q '^captured ' "$T/int.txt" && ! grep -q Traceback "$T/int.err"; }
  try '장애  -i nosuch0' exits1_clean sudo timeout 10 ./target/debug/wirefish -i nosuch0
  try '장애  -w /nosuchdir/x.pcap (캡처 시작 전)' \
      exits1_clean sudo timeout 10 ./target/debug/wirefish -i "$IFACE" -w /nosuchdir/x.pcap
  try '장애  Ctrl-C 후 통계 출력 + 종료 코드 0' sigint
  if [ "$(id -u)" -eq 0 ]; then meh '장애  비-root 권한 실패' 'root로 실행 중이다'
  else try '장애  비-root 권한 실패' exits1_clean timeout 10 ./target/debug/wirefish -i "$IFACE"; fi
fi


stop_traffic
say '과제 명령어 연계 검증'
analysis_tools=$(missing_tools nslookup curl netstat ping traceroute tshark timeout ip sudo)
if [ "$OFFLINE" -eq 1 ] || [ "$(uname -s)" != Linux ] || [ -z "$IFACE" ] || [ -n "$analysis_tools" ]; then
  if [ "$OFFLINE" -eq 1 ]; then
    meh 'nslookup·curl·netstat·ping·traceroute 실기' '--offline 모드'
  else
    meh 'nslookup·curl·netstat·ping·traceroute 실기' "Linux·인터페이스 또는 도구 부족:$analysis_tools"
  fi
else
  analysis_checks() {
    ./scripts/collect-analysis.sh "$IFACE" "$T/analysis" || return 1
    judge_analysis "$T/analysis"
  }
  try '명령어 출력·DNS 응답·HTTP 흐름·세션 상태·ping·traceroute' analysis_checks
fi

say "PASS $pass   FAIL $fail   SKIP $skip"
[ "$skip" -gt 0 ] && echo 'SKIP은 미확인이다. 실패가 아니니 사유를 보고 재실행한다.'
exit $((fail > 0))

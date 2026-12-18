# Ubuntu 26.04 WireGuard 게이트웨이

새 Ubuntu Server 26.04 LTS 한 대에 WireGuard, IPv4 전달, nftables SNAT, SSH 접근 제한을 설정합니다. PC와 휴대폰에 OFFICE와 ALL을 하나씩 발급합니다. 각 서버는 독립적으로 동작합니다.

## 설치 전

- 공인 IPv4를 직접 사용하는 **새 VPN 전용 VM**에서만 실행하세요. 기존 VPN, Docker, 공유 방화벽, NAT 뒤의 서버에는 적용하지 마세요.
- SSH 22로 접속한 일반 계정에 sudo 권한이 필요합니다. 현재 접속 출발지가 SSH 허용 목록에 있어야 합니다. 장비 콘솔도 준비하세요.
- 외부 방화벽에서 허용한 출발지의 TCP 51216과 사용 기기의 UDP 51820을 먼저 엽니다. 새 로그인 전에는 TCP 22를 유지합니다.
- 서버에 Python 3, curl, CA 인증서가 필요합니다. SSH와 sudo의 비밀번호 입력은 별표가 보이지 않을 수 있습니다. 비밀번호나 키를 명령문에 넣지 마세요.

## 1. 첫 번째 SSH 창에서 실행

아래 블록 전체를 Bash에 붙여넣습니다. SSH 공인 IP 목록은 쉼표로 구분한 단일 주소, OFFICE는 쉼표로 구분한 목적지 IPv4 CIDR입니다. 이후 서버의 공인 IPv4와 미사용 VPN 번호 N(1~254)을 입력합니다. 터널은 `10.77.N.0/24`를 사용합니다. 원래 로그인 셸에서 실행해야 하므로 미리 `sudo -i`를 실행하지 마세요.

```bash
(
set -eu
read -rp 'SSH IPv4 list: ' admins
read -rp 'OFFICE CIDR list: ' office
f=$(mktemp); trap 'rm -f -- "$f"' EXIT
curl -fsSL --proto '=https' --proto-redir '=https' 'https://raw.githubusercontent.com/jack-iebeecom/welcome/98499fe395925aa7025539ec0e472cf048c2ef39/ubuntu-wireguard/install.py' -o "$f"
echo "bcce8cabd74073e9854860385a08d907243fc88e210daab4c7aa421b56964237  $f" | sha256sum -c -
sudo /usr/bin/python3 -I "$f" install --connection "$SSH_CONNECTION" --admins "$admins" --office "$office"
)
```

설치기는 패키지를 업데이트하고 WireGuard용 키 5쌍을 서버에서 생성합니다. 기존 호스트명과 Netplan 설정, SSH 인증 방식은 유지합니다. SSH 51216은 허용한 공인 IP 및 지정 PC의 OFFICE 피어에서만 열립니다. 게시된 파일에 실제 허용 목록이나 키를 넣지 마세요.

## 2. 새 창으로 51216 로그인

`51216 ready`가 표시되면 첫 창을 유지하고 20분 안에 새 PuTTY 창에서 같은 서버와 계정으로 포트 **51216**에 로그인하세요. 서버 키 지문을 비교하고 새 셸은 그대로 둡니다. 첫 창에 `vpn ready`가 뜨면 TCP 22 리스너가 닫히고 재부팅 시 자동 시작이 설정됩니다. 이후 외부 방화벽의 22 허용도 정리하세요.

시간 초과나 적용 오류가 발생하면 설정을 복원합니다. 자동 복구 타이머는 24분 후 실행되며 성공 시 해제됩니다. 설치 중 재부팅하면 타이머가 사라질 수 있습니다. `SSH 22 restored`가 보이지 않으면 VM 콘솔에서 설치 중 출력된 `Console recovery` 명령을 root로 실행하세요. 패키지 업데이트는 유지됩니다.

## 3. 프로필 받기

새 SSH 창에서 필요한 명령만 한 줄씩 실행하세요. PC 명령은 **Windows PowerShell에서 실행할 scp 한 줄**을 출력합니다. 지문을 대조하고 10분 안에 내려받은 ZIP을 WireGuard의 파일 가져오기로 등록하세요. 시간이 지나면 PC 명령으로 다시 발급할 수 있습니다. 동일한 기기 키를 사용합니다.

```bash
sudo /usr/local/sbin/vpn-gateway pc
```

휴대폰은 WireGuard 앱에서 QR 코드 스캔을 선택하고 아래 두 명령을 각각 따로 실행합니다. QR이 잘리면 PuTTY 창을 넓히고 글씨 크기를 줄이세요.

```bash
sudo /usr/local/sbin/vpn-gateway mobile-office
```

```bash
sudo /usr/local/sbin/vpn-gateway mobile-all
```

**ZIP과 QR에는 개인키가 포함됩니다.** 화면 녹화·세션 기록을 끈 개인 터미널에서만 사용하고, 등록 후 PC의 ZIP은 삭제하세요. 서버의 원본은 `/etc/wireguard/vpn-clients`에 root 전용으로 남습니다. ZIP의 10분 만료는 서버의 임시 사본에만 적용됩니다.

| 프로필 | 끝자리 | 통신 범위 |
| --- | --- | --- |
| PC OFFICE | .6 | 회사 목적지와 해당 서버 공인 IP의 SSH 51216 |
| 모바일 OFFICE | .8 | 회사 목적지 중 해당 게이트웨이 공인 IP 제외 |
| PC ALL / 모바일 ALL | .2 / .4 | 공용 IPv4 인터넷, DNS 1.1.1.1과 1.0.0.1 |

기기당 하나만 켭니다. ALL은 IPv6 기본 경로도 터널로 보내며 이 서버는 IPv6 인터넷 출구를 제공하지 않습니다. OFFICE는 일반 인터넷과 기존 DNS를 유지합니다. 다른 업무 서버에서 새 VPN 출구를 허용해야 한다면 해당 서버의 SSH·RDP 규칙을 별도로 변경하세요.

## 확인 및 참고

PC OFFICE로 서버 공인 IP의 SSH 51216에 접속하고, ALL에서는 외부에 보이는 IPv4가 VPN 서버의 공인 IP인지 확인하세요. `reboot pending`은 업데이트 후 재시작이 대기 중이라는 뜻입니다. 유지보수 시간에 재부팅한 후 접속을 확인합니다.

[WireGuard 키 생성과 연결 유지](https://www.wireguard.com/quickstart/) · [Ubuntu의 VPN 기본 경로](https://ubuntu.com/server/docs/how-to/wireguard-vpn/vpn-as-the-default-gateway/) · [Ubuntu OpenSSH 설정](https://ubuntu.com/server/docs/how-to/security/openssh-server/)

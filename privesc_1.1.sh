#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  KONFIGURASI WARNA & TAMPILAN
# ─────────────────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BLUE='\033[0;34m'
MAGENTA='\033[0;35m'
WHITE='\033[1;37m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m' # No Color
# ─────────────────────────────────────────────────────────────────────────────
#  VARIABEL GLOBAL – WORKING MEMORY (fakta kondisi sistem)
#  Setiap variabel merepresentasikan satu fakta (F01–F46)
# ─────────────────────────────────────────────────────────────────────────────
F01=0 F02=0 F03=0 F04=0 F05=0
F06=0 F07=0 F08=0 F09=0
F10=0 F11=0 F12=0 F13=0 F14=0
F15=0 F16=0 F17=0 F18=0 F19=0 F20=0
F21=0 F22=0 F23=0 F24=0 F25=0 F26=0
F27=0 F28=0 F29=0 F30=0 F31=0 F32=0
F33=0 F34=0 F35=0 F36=0 F37=0 F38=0
F39=0 F40=0 F41=0 F42=0 F43=0
F44=0 F45=0 F46=0

# Array penyimpan hasil diagnosis (konklusi forward chaining)
declare -a DIAGNOSA=()
declare -a MITIGASI=()
declare -a MITRE_ID=()
declare -a MITRE_TEKNIK=()
# Log detail fakta yang ditemukan per rule
declare -A FAKTA_LOG
# ─────────────────────────────────────────────────────────────────────────────
#  FUNGSI UTILITAS
# ─────────────────────────────────────────────────────────────────────────────
log_fakta() {
    local rule="$1"
    local kode="$2"
    local deskripsi="$3"
    FAKTA_LOG["${rule}"]="${FAKTA_LOG[$rule]}    ${GREEN}✔${NC} [${kode}] ${deskripsi}\n"
}
log_tidak_ada() {
    local rule="$1"
    local kode="$2"
    local deskripsi="$3"
    FAKTA_LOG["${rule}"]="${FAKTA_LOG[$rule]}    ${RED}✘${NC} [${kode}] ${deskripsi}\n"
}
header() {
    echo -e "\n${BOLD}${CYAN}══════════════════════════════════════════════════════════════════${NC}"
    echo -e "${BOLD}${WHITE}  $1${NC}"
    echo -e "${BOLD}${CYAN}══════════════════════════════════════════════════════════════════${NC}\n"
}
subheader() {
    echo -e "\n${BOLD}${YELLOW}  ▶ $1${NC}"
    echo -e "  ${DIM}──────────────────────────────────────────────────${NC}"
}
# cetak_banner() {
#     clear
#     echo -e "${BOLD}${BLUE}"
#     cat << 'EOF'
#   # ╔═══════════════════════════════════════════════════════════════════╗
#   # ║      SISTEM PAKAR DIAGNOSA PRIVILEGE ESCALATION DI LINUX         ║
#   # ║      Forward Chaining  ×  MITRE ATT&CK v18                       ║
#   # ║      Politeknik Negeri Jember – Teknik Informatika – 2026        ║
#   # ╚═══════════════════════════════════════════════════════════════════╝
# EOF
#    echo -e "${NC}"
#    echo -e "  ${DIM}Target    : $(hostname) | $(uname -r)${NC}"
#    echo -e "  ${DIM}User      : $(whoami) | UID=$(id -u)${NC}"
#    echo -e "  ${DIM}Waktu     : $(date '+%Y-%m-%d %H:%M:%S')${NC}"
#    echo -e "  ${DIM}Distribusi: $(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '"')${NC}"
#    echo ""
#}

# ─────────────────────────────────────────────────────────────────────────────
#  FASE 1 – AKUISISI FAKTA (Pemindaian Host-Based Otomatis)
#  Setiap fungsi memindai satu kelompok fakta dan mengisi working memory
# ─────────────────────────────────────────────────────────────────────────────
akuisisi_r1_suid_find() {
    subheader "R1 – Akuisisi Fakta: Privesc SUID Find"
    # F01: Permission SUID pada /usr/bin/find (nilai oktal 4000 / bit s)
    if [[ $(stat -c "%a" /usr/bin/find) =~ ^4 ]]; then
        F01=1; log_fakta "R1" "F01" "SUID bit aktif pada /usr/bin/find (permission 4xxx)"
    else
        log_tidak_ada "R1" "F01" "SUID bit TIDAK aktif pada /usr/bin/find"
    fi
    # F02: File dimiliki oleh root
    local owner
    owner=$(stat -c '%U' /usr/bin/find 2>/dev/null)
    if [[ "$owner" == "root" ]]; then
        F02=1; log_fakta "R1" "F02" "Pemilik file /usr/bin/find adalah root"
    else
        log_tidak_ada "R1" "F02" "Pemilik file /usr/bin/find bukan root (owner: ${owner})"
    fi
    # F03: Terdapat file find (atau salinannya) di direktori shared memory /dev/shm
    if find /dev/shm -name "find" -type f 2>/dev/null | grep -q .; then
        F03=1; log_fakta "R1" "F03" "Ditemukan file 'find' di /dev/shm (shared memory)"
    else
        log_tidak_ada "R1" "F03" "Tidak ada file 'find' di /dev/shm"
    fi
    # F04 (shared): Pengguna biasa berada di group yang sama dengan administrator
    local admin_groups
    admin_groups=$(groups 2>/dev/null)
    if echo "$admin_groups" | grep -Eq "sudo|admin|wheel"; then
        F04=1; log_fakta "R1" "F04" "Pengguna berada di group administrator"
    else
        log_tidak_ada "R1" "F04" "Pengguna TIDAK berada di group privileged"
    fi
    # F05: find memiliki opsi -exec (shell escape)
    if /usr/bin/find --help 2>&1 | grep -q "\-exec"; then
        F05=1; log_fakta "R1" "F05" "/usr/bin/find mendukung opsi -exec (shell escape)"
    else
        log_tidak_ada "R1" "F05" "/usr/bin/find tidak mendukung -exec"
    fi
}
akuisisi_r2_sgid_nano() {
    subheader "R2 – Akuisisi Fakta: Privesc SGID Nano"
    # F06: SGID bit aktif pada /usr/bin/nano (nilai oktal 2000)
    if find /usr/bin/nano -perm -2000 -type f; then
        F06=1; log_fakta "R2" "F06" "SGID bit aktif pada /usr/bin/nano (permission 2xxx)"
    else
        log_tidak_ada "R2" "F06" "SGID bit TIDAK aktif pada /usr/bin/nano"
    fi
    # F07: Pengguna biasa dapat membaca/menulis /etc/shadow (indikasi konfigurasi lemah)
    if [[ -r /etc/shadow ]]; then
        F07=1; log_fakta "R2" "F07" "Pengguna biasa dapat membaca /etc/shadow (konfigurasi berbahaya)"
    else
        log_tidak_ada "R2" "F07" "/etc/shadow tidak dapat dibaca oleh pengguna biasa"
    fi
    # F08: Sticky bit pada direktori kritis (permission 1000)
    if stat /tmp 2>/dev/null | grep -q "1[0-9][0-9][0-9]" || \
        stat /var/tmp 2>/dev/null | grep -q "1[0-9][0-9][0-9]"; then
        F08=1; log_fakta "R2" "F08" "Sticky bit (1xxx) aktif pada direktori /tmp atau /var/tmp"
    else
        log_tidak_ada "R2" "F08" "Sticky bit tidak terdeteksi pada direktori temporary"
    fi
    # F09: nano mendukung shell escape (Execute Command / internal buffer)
    local nano_ver
    nano_ver=$(nano --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+' | head -1)
    if [[ -n "$nano_ver" ]]; then
        F09=1; log_fakta "R2" "F09" "nano terinstal (v${nano_ver}), mendukung Execute Command (^T/^R)"
    else
        log_tidak_ada "R2" "F09" "nano tidak terdeteksi atau tidak mendukung shell escape"
    fi
    # F04 sudah diisi oleh R1 (shared fact)
}
akuisisi_r3_sudo_privilege_drop() {
    subheader "R3 – Akuisisi Fakta: Sudo Privilege Drop"
    # F10: Entri NOPASSWD tampil dari output sudo -l
    if sudo -l | grep -q "NOPASSWD"; then
        F10=1; log_fakta "R3" "F10" "Entri NOPASSWD ditemukan pada output sudo -l"
    else
        log_tidak_ada "R3" "F10" "Entri NOPASSWD tidak ditemukan pada sudo -l"
    fi
    # F11: Pengguna biasa dapat mengeksekusi file sebagai root melalui sudo
    if sudo -l | grep -Eq "^\s*\(root\)|^\s*\(ALL\)"; then
        F11=1; log_fakta "R3" "F11" "Pengguna dapat menjalankan perintah sebagai root via sudo"
    else
        log_tidak_ada "R3" "F11" "Pengguna tidak memiliki izin eksekusi sudo sebagai root"
    fi
    # F12: Versi sudo minimal 1.9.17p2
    local sudo_ver
    sudo_ver=$(sudo --version| head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9p]+' | head -1)
    if [[ -n "$sudo_ver" ]]; then
        local major minor
        major=$(echo "$sudo_ver" | cut -d. -f1)
        minor=$(echo "$sudo_ver" | cut -d. -f2)
        if [[ "$major" -gt 1 ]] || { [[ "$major" -eq 1 ]] && [[ "$minor" -ge 9 ]]; }; then
            F12=1; log_fakta "R3" "F12" "Versi sudo: ${sudo_ver}"
        else
            log_tidak_ada "R3" "F12" "Versi sudo: ${sudo_ver} (minimal 1.9.17p2)"
        fi
    else
        log_tidak_ada "R3" "F12" "sudo tidak terdeteksi"
    fi
    # F13: Pengguna biasa dapat membaca /etc/sudoers
    if [[ -r /etc/sudoers ]]; then
        F13=1; log_fakta "R3" "F13" "Pengguna dapat membaca /etc/sudoers (konfigurasi berbahaya)"
    else
        log_tidak_ada "R3" "F13" "/etc/sudoers tidak dapat dibaca oleh pengguna biasa"
    fi
    # F14: Sistem menggunakan mailer untuk log kegagalan password sudo
    if grep -rq "mail_badpass\|mailto\|Mailer" /etc/sudoers /etc/sudoers.d/ 2>/dev/null; then
        F14=1; log_fakta "R3" "F14" "Sistem dikonfigurasi menggunakan mailer untuk log password salah"
    else
        log_tidak_ada "R3" "F14" "Mailer sudo tidak dikonfigurasi"
    fi
}
akuisisi_r4_sudo_caching() {
    subheader "R4 – Akuisisi Fakta: Sudo Caching"
    # F15: Token sudo aktif di /var/run/sudo/ts/
    local username
    username=$(whoami)
    if [[ -d "/var/run/sudo/ts/" ]] && ls "/var/run/sudo/ts/${username}" 2>/dev/null | grep -q .; then
        F15=1; log_fakta "R4" "F15" "Token sudo aktif ditemukan di /var/run/sudo/ts/${username}"
    elif [[ -d "/var/run/sudo/ts/" ]]; then
        F15=1; log_fakta "R4" "F15" "Direktori token sudo /var/run/sudo/ts/ ada dan dapat diakses"
    else
        log_tidak_ada "R4" "F15" "Tidak ada token sudo aktif di /var/run/sudo/ts/"
    fi
    # F16: timestamp_timeout > 15 menit
    local timeout_val
    timeout_val=$(sudo -l | grep -oP "timestamp_timeout=\K-?[0-9]+" | head -1)
    if [[ -z "$timeout_val" ]]; then
        timeout_val=$(grep -rh "timestamp_timeout" /etc/sudoers /etc/sudoers.d/ 2>/dev/null \
            | grep -oP "timestamp_timeout\s*=\s*\K-?[0-9]+" | head -1)
    fi

    if [[ -n "$timeout_val" ]]; then
	    if [[ "$timeout_val" -eq -1 ]]; then
		    F16=1; log_fakta "R4" "F16" "timestamp_timeout = -1"
	    elif [[ "$timeout_val" -eq 0 ]]; then
		    log_tidak_ada "R4" "F16" "timestamp_timeout = 0"
	    elif [[ "$timeout_val" -gt 15 ]]; then
		    F16=1; log_fakta "R4" "F16" "timestamp_timeout = ${timeout_val}"
	    else
		    log_tidak_ada "R4" "F16" "timestamp_timeout = ${timeout_val}"
	    fi
    else
	    log_tidak_ada "R4" "F16" "timestamp_timeout tidak dikonfigurasi (default sistem = 15 menit)"
    fi

    # F17: tty_tickets = off
    if grep -rq "!tty_tickets\|tty_tickets\s*=\s*off" /etc/sudoers /etc/sudoers.d/ 2>/dev/null; then
        F17=1; log_fakta "R4" "F17" "tty_tickets = off (token sudo tidak terikat pada TTY tertentu)"
    else
        log_tidak_ada "R4" "F17" "tty_tickets = on (default aman)"
    fi
    # F18: ASLR dinonaktifkan (randomize_va_space = 0)
    local aslr
    aslr=$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null)
    if [[ "$aslr" == "0" ]]; then
        F18=1; log_fakta "R4" "F18" "ASLR dinonaktifkan: /proc/sys/kernel/randomize_va_space = 0"
    else
        log_tidak_ada "R4" "F18" "ASLR aktif: randomize_va_space = ${aslr:-tidak terbaca}"
    fi
    # F19: Pengguna biasa dapat melakukan ptrace (sys call)
    local ptrace_scope
    ptrace_scope=$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null)
    if [[ "$ptrace_scope" == "0" ]]; then
        F19=1; log_fakta "R4" "F19" "ptrace_scope = 0 – semua pengguna dapat melakukan ptrace"
    else
        log_tidak_ada "R4" "F19" "ptrace_scope = ${ptrace_scope:-tidak terbaca} (ptrace dibatasi)"
    fi
    # F20: Permission TTY session = 666 (/dev/pts/*)
    local tty_perm
    tty_perm=$(stat -c '%a' /dev/pts/0 2>/dev/null || stat -c '%a' /dev/tty 2>/dev/null)
    if [[ "$tty_perm" == "666" ]]; then
        F20=1; log_fakta "R4" "F20" "Permission /dev/pts = 666 (world-writable TTY)"
    else
        log_tidak_ada "R4" "F20" "Permission TTY = ${tty_perm:-tidak terbaca} (aman)"
    fi
}
akuisisi_r5_inputplumber() {
    subheader "R5 – Akuisisi Fakta: InputPlumber Lack of D-Bus Auth"
    # F21: Versi inputplumber minimal 0.69.0
    local ip_ver
    ip_ver=$(inputplumber --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
    if [[ -z "$ip_ver" ]]; then
        ip_ver=$(dpkg -l inputplumber 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
        ip_ver=${ip_ver:-$(pacman -Q inputplumber 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')}
    fi
    if [[ -n "$ip_ver" ]]; then
        local major minor
        major=$(echo "$ip_ver" | cut -d. -f1)
        minor=$(echo "$ip_ver" | cut -d. -f2)
        if [[ "$major" -gt 0 ]] || { [[ "$major" -eq 0 ]] && [[ "$minor" -ge 69 ]]; }; then
            F21=1; log_fakta "R5" "F21" "inputplumber terinstal, versi: ${ip_ver} (≥ 0.69.0)"
        else
            log_tidak_ada "R5" "F21" "inputplumber versi ${ip_ver} (< 0.69.0, tidak rentan)"
        fi
    else
        log_tidak_ada "R5" "F21" "inputplumber tidak terinstal"
    fi
    # F22: Polkit auth inputplumber dinonaktifkan secara default
    if find /usr/share/polkit-1/actions/ -name "*inputplumber*" 2>/dev/null | grep -q .; then
        if grep -l "inputplumber" /usr/share/polkit-1/actions/*.policy 2>/dev/null | \
            xargs grep -q "auth_admin\|auth_self" 2>/dev/null; then
            log_tidak_ada "R5" "F22" "Polkit auth inputplumber AKTIF (aman)"
        else
            F22=1; log_fakta "R5" "F22" "Polkit auth inputplumber ditemukan namun tidak mewajibkan autentikasi"
        fi
    else
        F22=1; log_fakta "R5" "F22" "Tidak ada kebijakan Polkit untuk inputplumber (auth disabled)"
    fi
    # F23: Izin D-Bus inputplumber terbuka untuk semua user
    if find /usr/share/dbus-1/ /etc/dbus-1/ -name "*inputplumber*" 2>/dev/null | grep -q .; then
        if grep -l "inputplumber" /usr/share/dbus-1/system.d/*.conf \
            /etc/dbus-1/system.d/*.conf 2>/dev/null | \
            xargs grep -q "allow.*send_destination" 2>/dev/null; then
            F23=1; log_fakta "R5" "F23" "D-Bus inputplumber mengizinkan semua user mengirim pesan"
        else
            log_tidak_ada "R5" "F23" "D-Bus inputplumber memiliki pembatasan akses"
        fi
    else
        log_tidak_ada "R5" "F23" "Tidak ada konfigurasi D-Bus inputplumber"
    fi
    # F24: Perangkat keyboard virtual baru yang tidak diketahui muncul
    if ls /dev/input/event* 2>/dev/null | wc -l | grep -qE "^[3-9]|^[0-9]{2}"; then
        F24=1; log_fakta "R5" "F24" "Terdeteksi banyak perangkat input (≥3): $(ls /dev/input/event* 2>/dev/null | wc -l) device"
    else
        log_tidak_ada "R5" "F24" "Jumlah perangkat input normal: $(ls /dev/input/event* 2>/dev/null | wc -l) device"
    fi
    # F25: Penggunaan RAM tidak wajar oleh proses inputplumber
    local ip_mem
    ip_mem=$(ps aux 2>/dev/null | awk '/inputplumber/ && !/awk/{print $4}' | head -1)
    if [[ -n "$ip_mem" ]]; then
        local ip_mem_int
        ip_mem_int=$(echo "$ip_mem" | cut -d. -f1)
        if [[ "$ip_mem_int" -gt 5 ]]; then
            F25=1; log_fakta "R5" "F25" "inputplumber menggunakan ${ip_mem}% RAM (tidak wajar)"
        else
            log_tidak_ada "R5" "F25" "inputplumber menggunakan ${ip_mem}% RAM (normal)"
        fi
    else
        log_tidak_ada "R5" "F25" "Proses inputplumber tidak sedang berjalan"
    fi
    # F26: Upaya pembacaan .bash_history via CreateCompositeDevice
    if journalctl -n 200 --no-pager 2>/dev/null | grep -qiE "CreateCompositeDevice|bash_history.*inputplumber"; then
        F26=1; log_fakta "R5" "F26" "Log menunjukkan upaya CreateCompositeDevice membaca .bash_history"
    else
        log_tidak_ada "R5" "F26" "Tidak ada indikasi CreateCompositeDevice pada log"
    fi
}
akuisisi_r6_cron() {
    subheader "R6 – Akuisisi Fakta: Cron Vulnerability"
    # F27: Cron job yang dijalankan oleh root
    if crontab -l -u root 2>/dev/null | grep -v "^#" | grep -q "\S"; then
        F27=1; log_fakta "R6" "F27" "Terdapat cron job aktif milik root"
    elif grep -h "root" /etc/cron* /var/spool/cron/crontabs/* 2>/dev/null | grep -v "^#" | grep -q "\S"; then
        F27=1; log_fakta "R6" "F27" "Terdapat entri cron root di /etc/cron* atau /var/spool/cron"
    else
        log_tidak_ada "R6" "F27" "Tidak ditemukan cron job milik root"
    fi
    # F28: Pengguna biasa dapat read/write pada file crontab
    local cron_writable=0
    for f in /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/*; do
        if [[ -f "$f" ]] && [[ -w "$f" ]]; then
            F28=1; cron_writable=1
            log_fakta "R6" "F28" "File crontab dapat ditulis oleh pengguna biasa: ${f}"
            break
        fi
    done
    [[ "$cron_writable" -eq 0 ]] && log_tidak_ada "R6" "F28" "Tidak ada file crontab yang dapat ditulis pengguna biasa"
    # F29: PATH crontab tidak menggunakan absolute path
    if grep -h "PATH" /etc/crontab /etc/cron.d/* 2>/dev/null | grep -q "^PATH"; then
        if grep -hE "^\s*[*0-9]" /etc/crontab /etc/cron.d/* 2>/dev/null | \
            grep -vE "/(bin|usr|sbin|opt)/" | grep -qv "^#"; then
            F29=1; log_fakta "R6" "F29" "Ditemukan perintah cron tanpa absolute path (PATH hijacking risk)"
        else
            log_tidak_ada "R6" "F29" "Semua perintah cron menggunakan absolute path"
        fi
    else
        F29=1; log_fakta "R6" "F29" "PATH tidak didefinisikan secara eksplisit di crontab (berbahaya)"
    fi
    # F30: Permission crontab = 666 (world-writable)
    local cron_perm
    cron_perm=$(stat -c '%a' /etc/crontab 2>/dev/null)
    if [[ "$cron_perm" == "666" ]] || [[ "$cron_perm" == "777" ]]; then
        F30=1; log_fakta "R6" "F30" "Permission /etc/crontab = ${cron_perm} (world-writable!)"
    else
        log_tidak_ada "R6" "F30" "Permission /etc/crontab = ${cron_perm:-tidak terbaca} (aman)"
    fi
    # F31: Log cron menunjukkan eksekusi berkala setiap menit
    if journalctl -u cron -n 60 --no-pager 2>/dev/null | grep -q "CRON"; then
        F31=1; log_fakta "R6" "F31" "Log journalctl menunjukkan eksekusi cron job aktif"
    elif grep -q "CRON" /var/log/syslog 2>/dev/null; then
        F31=1; log_fakta "R6" "F31" "Log /var/log/syslog menunjukkan aktivitas cron"
    else
        log_tidak_ada "R6" "F31" "Tidak ada log cron berkala yang terdeteksi"
    fi
    # F32: Terdapat wildcard (*) pada crontab
    if grep -hE "\*" /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* 2>/dev/null | \
        grep -vE "^\s*#" | grep -qE "[[:space:]]\*[[:space:]]|/\*|tar|rsync|chown|chmod"; then
        F32=1; log_fakta "R6" "F32" "Wildcard (*) berbahaya ditemukan di argumen perintah crontab"
    else
        log_tidak_ada "R6" "F32" "Tidak ada wildcard berbahaya pada perintah crontab"
    fi
}
akuisisi_r7_symlink_race() {
    subheader "R7 – Akuisisi Fakta: Symlink Race Condition"
    # F33: Pembuatan file/link di direktori temporary secara cepat & berulang
    if find /var/spool/atjobs /tmp -maxdepth 1 -newer /proc/1 -type l 2>/dev/null | grep -q .; then
        F33=1; log_fakta "R7" "F33" "Terdapat symlink baru di /var/spool/atjobs atau /tmp (dibuat setelah boot)"
    else
        log_tidak_ada "R7" "F33" "Tidak ada symlink mencurigakan di direktori temporary"
    fi
    # F34: inotify mendeteksi aktivitas tinggi di /var/spool/atjobs
    if which inotifywait &>/dev/null; then
        local inotify_count
        inotify_count=$(inotifywait -r -e create,delete,moved_to /var/spool/atjobs \
            --timeout 2 2>&1 | grep -c "CREAT\|DELETE\|MOVE" || true)
        if [[ "$inotify_count" -gt 0 ]]; then
            F34=1; log_fakta "R7" "F34" "inotify mendeteksi ${inotify_count} event CREATE/DELETE/MOVE di /var/spool/atjobs"
        else
            log_tidak_ada "R7" "F34" "inotify tidak mendeteksi aktivitas tinggi di /var/spool/atjobs"
        fi
    else
        log_tidak_ada "R7" "F34" "inotifywait tidak tersedia (install inotify-tools)"
    fi
    # F35: Pemanggilan lstat() dan open() pada file yang sama dalam interval singkat
    if journalctl -n 500 --no-pager 2>/dev/null | grep -qE "lstat|TOCTOU|race"; then
        F35=1; log_fakta "R7" "F35" "Log menunjukkan indikasi pemanggilan lstat() berulang (TOCTOU)"
    elif [[ -f /var/log/syslog ]] && grep -q "lstat\|race" /var/log/syslog 2>/dev/null; then
        F35=1; log_fakta "R7" "F35" "Indikasi TOCTOU race condition ditemukan di /var/log/syslog"
    else
        log_tidak_ada "R7" "F35" "Tidak ada indikasi lstat()/open() race pada log sistem"
    fi
    # F36: Pesan error "File Exist" atau "No such file" di syslog
    if grep -E "File exists|No such file" /var/log/syslog 2>/dev/null | \
        grep -qi "atjob\|tmp\|race\|spoo"; then
        F36=1; log_fakta "R7" "F36" "Error 'File exists/No such file' terkait direktori spool ditemukan di syslog"
    else
        log_tidak_ada "R7" "F36" "Tidak ada error file race condition di syslog"
    fi
    # F37: Proses tidak dikenal memasang watchpoint pada /var/spool/atjobs
    if ls -la /proc/*/fd 2>/dev/null | grep -q "atjobs"; then
        F37=1; log_fakta "R7" "F37" "Proses aktif memiliki file descriptor ke /var/spool/atjobs"
    else
        log_tidak_ada "R7" "F37" "Tidak ada proses yang memantau /var/spool/atjobs secara aktif"
    fi
    # F38: Regular file berubah menjadi symbolic link
    local changed_to_symlink=0
    for d in /tmp /var/spool/atjobs; do
        if [[ -d "$d" ]]; then
            while IFS= read -r f; do
                if [[ -L "$f" ]]; then
                    changed_to_symlink=1
                    F38=1
                    log_fakta "R7" "F38" "Symbolic link mencurigakan ditemukan: ${f} → $(readlink -f "$f" 2>/dev/null)"
                    break 2
                fi
            done < <(find "$d" -maxdepth 2 -newer /proc/1 2>/dev/null)
        fi
    done
    [[ "$changed_to_symlink" -eq 0 ]] && log_tidak_ada "R7" "F38" "Tidak ada regular file yang berubah menjadi symlink"
}
akuisisi_r8_systemd_timers() {
    subheader "R8 – Akuisisi Fakta: Systemd Timers"
    # F39: Major release Systemd minimal 248
    local systemd_ver
    systemd_ver=$(systemctl --version 2>/dev/null | head -1 | grep -oE '[0-9]+' | head -1)
    if [[ -n "$systemd_ver" ]] && [[ "$systemd_ver" -ge 248 ]]; then
        F39=1; log_fakta "R8" "F39" "Systemd versi ${systemd_ver} terinstal (≥ 248)"
    else
        log_tidak_ada "R8" "F39" "Systemd versi ${systemd_ver:-tidak terdeteksi} (< 248 atau tidak ada)"
    fi
    # F40: Muncul file .timer baru di /etc/systemd/system/ yang bukan dibuat admin
    local suspicious_timers=()
    while IFS= read -r tf; do
        local owner
        owner=$(stat -c '%U' "$tf" 2>/dev/null)
        if [[ "$owner" != "root" ]]; then
            suspicious_timers+=("$tf (owner: $owner)")
        fi
    done < <(find /etc/systemd/system/ -name "*.timer" -newer /proc/1 2>/dev/null)
    if [[ "${#suspicious_timers[@]}" -gt 0 ]]; then
        F40=1
        for t in "${suspicious_timers[@]}"; do
            log_fakta "R8" "F40" "Timer mencurigakan: ${t}"
        done
    else
        log_tidak_ada "R8" "F40" "Tidak ada .timer baru yang dibuat oleh non-admin di /etc/systemd/system/"
    fi
    # F41: Proses pengguna biasa memantau perubahan direktori unit sistem
    if ps aux 2>/dev/null | grep -vE "grep|$$" | grep -q "inotify.*systemd\|watch.*systemd"; then
        F41=1; log_fakta "R8" "F41" "Proses pengguna biasa terdeteksi memantau perubahan direktori systemd"
    else
        log_tidak_ada "R8" "F41" "Tidak ada proses yang memantau direktori unit systemd"
    fi
    # F42: journalctl menunjukkan service dari timer gagal berkali-kali
    if journalctl -n 200 --no-pager 2>/dev/null | \
        grep -qE "Failed to start|Unit .*.service failed|start request repeated too quickly"; then
        F42=1; log_fakta "R8" "F42" "journalctl menunjukkan kegagalan service berulang yang dipicu timer"
    else
        log_tidak_ada "R8" "F42" "Tidak ada kegagalan service berulang yang terdeteksi di journal"
    fi
    # F43: CPU usage 95% tepat saat timer berjalan
    local cpu_usage raw idle
    # -bn2: sample ke-2 = delta valid | tail -1: ambil baris terakhir
    raw=$(top -bn2 -d 0.5 2>/dev/null | grep "Cpu(s)" | tail -1)
    # grep -oP idle: robust terhadap format mepet (100.0 us tanpa spasi)
    idle=$(echo "$raw" | grep -oP '[\d.]+(?=\s*id)')
    cpu_usage=$(echo "100 - ${idle:-100}" | bc | cut -d. -f1)

    if [[ -n "$cpu_usage" ]] && [[ "$cpu_usage" -ge 95 ]]; then
        F43=1; log_fakta "R8" "F43" "CPU usage saat ini: ${cpu_usage}% (≥95%, mencurigakan saat timer aktif)"
    else
        log_tidak_ada "R8" "F43" "CPU usage normal: ${cpu_usage:-tidak terbaca}%"
    fi
}
akuisisi_r9_rc_scripts() {
    subheader "R9 – Akuisisi Fakta: RC Scripts"
    # F44: File biner baru muncul di /tmp atau /dev/shm setelah reboot
    local new_bins=()
    for dir in /tmp /dev/shm; do
        while IFS= read -r f; do
            if file "$f" 2>/dev/null | grep -qiE "ELF|executable|script"; then
                new_bins+=("$f")
            fi
        done < <(find "$dir" -maxdepth 2 -newer /proc/1 -type f 2>/dev/null)
    done
    if [[ "${#new_bins[@]}" -gt 0 ]]; then
        F44=1
        for b in "${new_bins[@]}"; do
            log_fakta "R9" "F44" "File executable mencurigakan di /tmp atau /dev/shm: ${b}"
        done
    else
        log_tidak_ada "R9" "F44" "Tidak ada file biner baru di /tmp atau /dev/shm setelah reboot"
    fi
    # F45: File baru (<3 hari) di direktori /etc/rc.local.d/ atau /etc/rc.common
    local recent_rc=()
    for dir in /etc/rc.local.d /etc/rc.common; do
        if [[ -d "$dir" ]]; then
            while IFS= read -r f; do
                recent_rc+=("$f")
            done < <(find "$dir" -maxdepth 2 -mtime -3 -type f 2>/dev/null)
        fi
    done
    if [[ -f /etc/rc.local ]] && find /etc/rc.local -mtime -3 2>/dev/null | grep -q .; then
        recent_rc+=("/etc/rc.local")
    fi
    if [[ "${#recent_rc[@]}" -gt 0 ]]; then
        F45=1
        for r in "${recent_rc[@]}"; do
            log_fakta "R9" "F45" "File RC baru (<3 hari) ditemukan: ${r}"
        done
    else
        log_tidak_ada "R9" "F45" "Tidak ada file RC yang dimodifikasi dalam 3 hari terakhir"
    fi
    # F46: Pengguna biasa dapat modifikasi file boot rc.*
    local writable_rc=0
    for f in /etc/rc.local /etc/rc.common /etc/rc.d/* /etc/init.d/*; do
        if [[ -f "$f" ]] && [[ -w "$f" ]]; then
            F46=1; writable_rc=1
            log_fakta "R9" "F46" "File boot dapat ditulis pengguna biasa: ${f}"
            break
        fi
    done
    [[ "$writable_rc" -eq 0 ]] && log_tidak_ada "R9" "F46" "Tidak ada file boot rc.* yang dapat ditulis pengguna biasa"
}
# ─────────────────────────────────────────────────────────────────────────────
#  FASE 2 – INFERENCE ENGINE (Forward Chaining)
#  Mencocokkan fakta di Working Memory dengan Rule Base (IF → THEN)
# ─────────────────────────────────────────────────────────────────────────────
inference_engine() {
    header "FASE 2 – INFERENCE ENGINE (Forward Chaining)"
    # ── R1: IF F01 & F02 & F03 & F05 & F04 → V01 ──
    if [[ $F01 -eq 1 && $F02 -eq 1 && $F03 -eq 1 && $F05 -eq 1 && $F04 -eq 1 ]]; then
        DIAGNOSA+=("V01|Privesc SUID Find")
        MITRE_ID+=("T1548.001")
        MITRE_TEKNIK+=("Abuse Elevation Control Mechanism: Setuid and Setgid")
        MITIGASI+=("M01")
    fi
    # ── R2: IF F06 & F07 & F08 & F09 & F04 → V02 ──
    if [[ $F06 -eq 1 && $F07 -eq 1 && $F08 -eq 1 && $F09 -eq 1 && $F04 -eq 1 ]]; then
        DIAGNOSA+=("V02|Privesc SGID Nano")
        MITRE_ID+=("T1548.001")
        MITRE_TEKNIK+=("Abuse Elevation Control Mechanism: Setuid and Setgid")
        MITIGASI+=("M02")
    fi
    # ── R3: IF F10 & F11 & F12 & F13 & F14 → V03 ──
    if [[ $F10 -eq 1 && $F11 -eq 1 && $F12 -eq 1 && $F13 -eq 1 && $F14 -eq 1 ]]; then
        DIAGNOSA+=("V03|Sudo Privilege Drop")
        MITRE_ID+=("T1548.003")
        MITRE_TEKNIK+=("Abuse Elevation Control Mechanism: Sudo and Sudo Caching")
        MITIGASI+=("M03")
    fi
    # ── R4: IF F15 & F16 & F17 & F18 & F19 & F20 → V04 ──
    if [[ $F15 -eq 1 && $F16 -eq 1 && $F17 -eq 1 && $F18 -eq 1 && $F19 -eq 1 && $F20 -eq 1 ]]; then
        DIAGNOSA+=("V04|Sudo Caching")
        MITRE_ID+=("T1548.003")
        MITRE_TEKNIK+=("Abuse Elevation Control Mechanism: Sudo and Sudo Caching")
        MITIGASI+=("M04")
    fi
    # ── R5: IF F21 & F22 & F23 & F24 & F25 & F26 → V05 ──
    if [[ $F21 -eq 1 && $F22 -eq 1 && $F23 -eq 1 && $F24 -eq 1 && $F25 -eq 1 && $F26 -eq 1 ]]; then
        DIAGNOSA+=("V05|InputPlumber Lack of D-Bus Auth")
        MITRE_ID+=("T1548")
        MITRE_TEKNIK+=("Abuse Elevation Control Mechanism")
        MITIGASI+=("M05")
    fi
    # ── R6: IF F27 & F28 & F29 & F30 & F31 & F32 → V06 ──
    if [[ $F27 -eq 1 && $F28 -eq 1 && $F29 -eq 1 && $F30 -eq 1 && $F31 -eq 1 && $F32 -eq 1 ]]; then
        DIAGNOSA+=("V06|Cron")
        MITRE_ID+=("T1053.003")
        MITRE_TEKNIK+=("Scheduled Task/Job: Cron")
        MITIGASI+=("M06")
    fi
    # ── R7: IF F33 & F34 & F35 & F36 & F37 & F38 → V07 ──
    if [[ $F33 -eq 1 && $F34 -eq 1 && $F35 -eq 1 && $F36 -eq 1 && $F37 -eq 1 && $F38 -eq 1 ]]; then
        DIAGNOSA+=("V07|Symlink Race Condition")
        MITRE_ID+=("T1053.002")
        MITRE_TEKNIK+=("Scheduled Task/Job: At")
        MITIGASI+=("M07")
    fi
    # ── R8: IF F39 & F40 & F41 & F42 & F43 → V08 ──
    if [[ $F39 -eq 1 && $F40 -eq 1 && $F41 -eq 1 && $F42 -eq 1 && $F43 -eq 1 ]]; then
        DIAGNOSA+=("V08|Systemd Timers")
        MITRE_ID+=("T1053.006")
        MITRE_TEKNIK+=("Scheduled Task/Job: Systemd Timers")
        MITIGASI+=("M08")
    fi
    # ── R9: IF F44 & F45 & F46 → V09 ──
    if [[ $F44 -eq 1 && $F45 -eq 1 && $F46 -eq 1 ]]; then
        DIAGNOSA+=("V09|RC Scripts")
        MITRE_ID+=("T1037.004")
        MITRE_TEKNIK+=("Boot or Logon Initialization Scripts: RC Scripts")
        MITIGASI+=("M09")
    fi
}
# ─────────────────────────────────────────────────────────────────────────────
#  FASE 3 – OUTPUT: LAPORAN DIAGNOSIS & REKOMENDASI MITIGASI
# ─────────────────────────────────────────────────────────────────────────────
tampilkan_detail_fakta() {
    header "DETAIL FAKTA PER RULE (Working Memory)"
    local rules=(R1 R2 R3 R4 R5 R6 R7 R8 R9)
    local names=(
        "Privesc SUID Find"
        "Privesc SGID Nano"
        "Sudo Privilege Drop"
        "Sudo Caching"
        "InputPlumber Lack of D-Bus Auth"
        "Cron"
        "Symlink Race Condition"
        "Systemd Timers"
        "RC Scripts"
    )
    for i in "${!rules[@]}"; do
        local r="${rules[$i]}"
        echo -e "  ${BOLD}${MAGENTA}[${r}]${NC} ${BOLD}${names[$i]}${NC}"
        if [[ -n "${FAKTA_LOG[$r]}" ]]; then
            echo -e "${FAKTA_LOG[$r]}"
        else
            echo -e "    ${DIM}(tidak ada fakta yang direkam)${NC}\n"
        fi
    done
}

# ─────────────────────────────────────────────────────────────────────────────
#  FUNGSI CETAK MITIGASI
#  Menampilkan rekomendasi mitigasi secara terstruktur per kode vulnerability
# ─────────────────────────────────────────────────────────────────────────────
cetak_mitigasi() {
    local kode="$1"
    case "$kode" in
        M01)
            echo -e "    ${BOLD}${YELLOW}Rekomendasi Mitigasi [M01] – Privesc SUID Find:${NC}"
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 1:${NC} Hapus SUID bit pada /usr/bin/find dengan perintah:"
            echo -e "              ${CYAN}sudo chmod u-s /usr/bin/find${NC}"
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 2:${NC} Gunakan ${CYAN}setcap${NC} sebagai alternatif untuk memberikan"
            echo -e "              kapabilitas spesifik tanpa memberikan akses root penuh."
            echo -e "              Contoh: ${CYAN}sudo setcap cap_net_bind_service=+ep /usr/bin/find${NC}"
            ;;
        M02)
            echo -e "    ${BOLD}${YELLOW}Rekomendasi Mitigasi [M02] – Privesc SGID Nano:${NC}"
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 1:${NC} Hapus SGID bit pada /usr/bin/nano dengan perintah:"
            echo -e "              ${CYAN}sudo chmod g-s /usr/bin/nano${NC}"
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 2:${NC} Gunakan ${CYAN}sudoedit${NC} untuk melakukan perubahan pada"
            echo -e "              konfigurasi sistem agar tetap dalam akses yang aman."
            echo -e "              Contoh: ${CYAN}sudoedit /etc/hosts${NC}"
            ;;
        M03)
            echo -e "    ${BOLD}${YELLOW}Rekomendasi Mitigasi [M03] – Sudo Privilege Drop:${NC}"
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 1:${NC} Hapus entri ${CYAN}NOPASSWD${NC} pada file /etc/sudoers."
            echo -e "              Gunakan ${CYAN}sudo visudo${NC} untuk mengedit dengan aman."
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 2:${NC} Pastikan perintah yang diizinkan dalam sudoers tidak"
            echo -e "              memiliki fitur shell escape (contoh: hindari entri seperti"
            echo -e "              ${CYAN}(ALL) NOPASSWD: /usr/bin/find${NC} tanpa pembatasan argumen)."
            ;;
        M04)
            echo -e "    ${BOLD}${YELLOW}Rekomendasi Mitigasi [M04] – Sudo Caching:${NC}"
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 1:${NC} Atur nilai timeout sudo menjadi 0 pada /etc/sudoers"
            echo -e "              agar sesi otomatis direset setelah selesai:"
            echo -e "              ${CYAN}Defaults timestamp_timeout=0${NC}"
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 2:${NC} Gunakan perintah berikut untuk menghapus token sudo"
            echo -e "              secara manual setelah sesi administratif selesai:"
            echo -e "              ${CYAN}sudo --reset-timestamp${NC}"
            ;;
        M05)
            echo -e "    ${BOLD}${YELLOW}Rekomendasi Mitigasi [M05] – InputPlumber Lack of D-Bus Auth:${NC}"
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 1:${NC} Perbarui paket inputplumber ke versi terbaru (≥ 0.76.0)"
            echo -e "              menggunakan package manager sistem:"
            echo -e "              ${CYAN}sudo apt upgrade inputplumber${NC}  atau"
            echo -e "              ${CYAN}sudo pacman -Syu inputplumber${NC}"
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 2:${NC} Tambahkan kebijakan PolicyKit untuk membatasi akses"
            echo -e "              ke D-Bus Interface inputplumber agar hanya pengguna"
            echo -e "              terautentikasi yang dapat mengirim pesan ke daemon."
            ;;
        M06)
            echo -e "    ${BOLD}${YELLOW}Rekomendasi Mitigasi [M06] – Cron:${NC}"
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 1:${NC} Ubah kepemilikan dan izin write file script yang"
            echo -e "              dijalankan cron menjadi milik root dengan permission 644:"
            echo -e "              ${CYAN}sudo chown root:root <nama_script>${NC}"
            echo -e "              ${CYAN}sudo chmod 644 <nama_script>${NC}"
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 2:${NC} Gunakan ${CYAN}absolute path${NC} untuk semua perintah di"
            echo -e "              dalam file crontab guna mencegah PATH hijacking."
            echo -e "              Contoh: gunakan ${CYAN}/usr/bin/python3${NC} bukan hanya ${CYAN}python3${NC}."
            ;;
        M07)
            echo -e "    ${BOLD}${YELLOW}Rekomendasi Mitigasi [M07] – Symlink Race Condition:${NC}"
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 1:${NC} Aktifkan proteksi symlink kernel melalui sysctl:"
            echo -e "              ${CYAN}sudo sysctl -w fs.protected_symlinks=1${NC}"
            echo -e "              Untuk membuat permanen, tambahkan ke ${CYAN}/etc/sysctl.conf${NC}:"
            echo -e "              ${CYAN}fs.protected_symlinks = 1${NC}"
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 2:${NC} Pastikan program tidak menulis file sensitif ke"
            echo -e "              direktori /tmp tanpa pengecekan kepemilikan file terlebih dahulu."
            ;;
        M08)
            echo -e "    ${BOLD}${YELLOW}Rekomendasi Mitigasi [M08] – Systemd Timers:${NC}"
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 1:${NC} Batasi izin modifikasi file .timer dan .service"
            echo -e "              di direktori /etc/systemd/system/ hanya untuk root:"
            echo -e "              ${CYAN}sudo chmod 644 /etc/systemd/system/*.timer${NC}"
            echo -e "              ${CYAN}sudo chmod 644 /etc/systemd/system/*.service${NC}"
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 2:${NC} Lakukan audit pada file timer untuk memastikan"
            echo -e "              tidak dijalankan dengan ${CYAN}User=root${NC} jika tidak diperlukan."
            echo -e "              Periksa dengan: ${CYAN}grep -r 'User=' /etc/systemd/system/*.service${NC}"
            ;;
        M09)
            echo -e "    ${BOLD}${YELLOW}Rekomendasi Mitigasi [M09] – RC Scripts:${NC}"
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 1:${NC} Atur kepemilikan file rc agar dimiliki oleh root:"
            echo -e "              ${CYAN}sudo chown root:root /etc/rc.local${NC}"
            echo -e "              ${CYAN}sudo chown root:root /etc/rc.d/*${NC}"
            echo -e "    ${YELLOW}▸${NC} ${BOLD}Langkah 2:${NC} Hapus izin write pada pengguna biasa dengan"
            echo -e "              mengatur permission yang tepat pada file rc:"
            echo -e "              ${CYAN}sudo chmod 750 /etc/rc.local${NC}"
            echo -e "              ${CYAN}sudo chmod 750 /etc/rc.d/*${NC}"
            ;;
        *)
            echo -e "    ${DIM}(tidak ada rekomendasi mitigasi untuk kode: ${kode})${NC}"
            ;;
    esac
}

tampilkan_laporan() {
    header "LAPORAN DIAGNOSIS – SISTEM PAKAR PRIVILEGE ESCALATION"
    if [[ "${#DIAGNOSA[@]}" -eq 0 ]]; then
        echo -e "  ${GREEN}${BOLD}✔ TIDAK DITEMUKAN VULNERABILITY PRIVILEGE ESCALATION${NC}"
        echo -e "  ${DIM}Semua rule yang diuji tidak menghasilkan konklusi.${NC}"
        echo -e "  ${DIM}Sistem tampak dalam kondisi konfigurasi yang aman.${NC}\n"
        return
    fi
    echo -e "  ${RED}${BOLD}⚠ DITEMUKAN ${#DIAGNOSA[@]} VULNERABILITY PRIVILEGE ESCALATION${NC}\n"
    for i in "${!DIAGNOSA[@]}"; do
        local kode
        kode=$(echo "${DIAGNOSA[$i]}" | cut -d'|' -f1)
        local nama
        nama=$(echo "${DIAGNOSA[$i]}" | cut -d'|' -f2)
        local mitre="${MITRE_ID[$i]}"
        local teknik="${MITRE_TEKNIK[$i]}"
        local mitigasi="${MITIGASI[$i]}"

        echo -e "  ${BOLD}${RED}┌─── [${kode}] ${nama} ───${NC}"
        echo -e "  ${BOLD}│${NC}  ${BOLD}MITRE ATT&CK ID :${NC} ${CYAN}${mitre}${NC}"
        echo -e "  ${BOLD}│${NC}  ${BOLD}Teknik Serangan :${NC} ${teknik}"
        echo -e "  ${BOLD}│${NC}"
        echo -e "  ${BOLD}│${NC}  ${BOLD}${YELLOW}══ Rekomendasi Mitigasi ══${NC}"
        echo -e "  ${BOLD}│${NC}"
        # Cetak mitigasi dengan indentasi agar rata di dalam kotak
        cetak_mitigasi "$mitigasi" | sed 's/^/  │/'
        echo -e "  ${BOLD}${RED}└───────────────────────────────────────────${NC}\n"
    done
}

tampilkan_ringkasan() {
    header "RINGKASAN EKSEKUSI"
    # Hitung total fakta yang terpenuhi
    local total_fakta=0
    local vars=(F01 F02 F03 F04 F05 F06 F07 F08 F09 F10
        F11 F12 F13 F14 F15 F16 F17 F18 F19 F20
        F21 F22 F23 F24 F25 F26 F27 F28 F29 F30
        F31 F32 F33 F34 F35 F36 F37 F38 F39 F40
        F41 F42 F43 F44 F45 F46)
    for v in "${vars[@]}"; do
        [[ "${!v}" -eq 1 ]] && ((total_fakta++))
    done
    echo -e "  Total fakta dievaluasi  : ${BOLD}46 fakta${NC}"
    echo -e "  Fakta terpenuhi         : ${BOLD}${GREEN}${total_fakta} fakta${NC}"
    echo -e "  Total rule dievaluasi   : ${BOLD}9 rule${NC}"
    echo -e "  Vulnerability terdeteksi: ${BOLD}${RED}${#DIAGNOSA[@]} vulnerability${NC}"
    if [[ "${#DIAGNOSA[@]}" -gt 0 ]]; then
        echo -e "\n  ${BOLD}Daftar Vulnerability:${NC}"
        for d in "${DIAGNOSA[@]}"; do
            local kode nama
            kode=$(echo "$d" | cut -d'|' -f1)
            nama=$(echo "$d" | cut -d'|' -f2)
            echo -e "    ${RED}●${NC} [${kode}] ${nama}"
        done
    fi
    echo -e "\n  ${DIM}Selesai pada: $(date '+%Y-%m-%d %H:%M:%S')${NC}"
    # Simpan laporan ke file
    local report_file="/tmp/privesc_report_$(date +%Y%m%d_%H%M%S).txt"
    {
        echo "========================================================"
        echo " LAPORAN SISTEM PAKAR PRIVILEGE ESCALATION"
        echo " Tanggal: $(date '+%Y-%m-%d %H:%M:%S')"
        echo " Host: $(hostname) | User: $(whoami)"
        echo "========================================================"
        echo ""
        if [[ "${#DIAGNOSA[@]}" -eq 0 ]]; then
            echo "[AMAN] Tidak ditemukan vulnerability privilege escalation."
        else
            echo "[PERINGATAN] Ditemukan ${#DIAGNOSA[@]} vulnerability:"
            for i in "${!DIAGNOSA[@]}"; do
                echo ""
                echo "  [${MITRE_ID[$i]}] $(echo "${DIAGNOSA[$i]}" | cut -d'|' -f2)"
                echo "  Teknik: ${MITRE_TEKNIK[$i]}"
                echo "  Mitigasi:"
                case "${MITIGASI[$i]}" in
                    M01) echo "    1. Hapus SUID bit: sudo chmod u-s /usr/bin/find"
                         echo "    2. Gunakan setcap sebagai alternatif tanpa akses root penuh" ;;
                    M02) echo "    1. Hapus SGID bit: sudo chmod g-s /usr/bin/nano"
                         echo "    2. Gunakan sudoedit untuk perubahan konfigurasi sistem" ;;
                    M03) echo "    1. Hapus entri NOPASSWD pada /etc/sudoers"
                         echo "    2. Pastikan perintah sudoers tidak memiliki fitur shell escape" ;;
                    M04) echo "    1. Atur Defaults timestamp_timeout=0 pada /etc/sudoers"
                         echo "    2. Gunakan sudo --reset-timestamp setelah sesi administratif selesai" ;;
                    M05) echo "    1. Perbarui inputplumber ke versi terbaru (>= 0.76.0)"
                         echo "    2. Tambahkan kebijakan PolicyKit untuk membatasi akses D-Bus Interface" ;;
                    M06) echo "    1. Ubah izin script cron: chown root:root + chmod 644"
                         echo "    2. Gunakan absolute path untuk semua perintah di crontab" ;;
                    M07) echo "    1. Aktifkan proteksi symlink: sysctl -w fs.protected_symlinks=1"
                         echo "    2. Pastikan program tidak menulis file sensitif ke /tmp tanpa cek kepemilikan" ;;
                    M08) echo "    1. Batasi izin file .timer dan .service: chmod 644"
                         echo "    2. Audit file timer – pastikan tidak dijalankan dengan User=root" ;;
                    M09) echo "    1. Atur kepemilikan: chown root:root /etc/rc.*"
                         echo "    2. Hapus izin write pengguna biasa: chmod 750 /etc/rc.local" ;;
                esac
            done
        fi
        echo ""
        echo "========================================================"
    } > "$report_file" 2>/dev/null
    echo -e "\n  ${DIM}Laporan disimpan ke: ${report_file}${NC}\n"
}
# ─────────────────────────────────────────────────────────────────────────────
#  MAIN – ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────
main() {
    #cetak_banner
    # ── FASE 1: Akuisisi Fakta (pemindaian host-based) ──
    header "FASE 1 – AKUISISI FAKTA (Host-Based Scanning)"
    akuisisi_r1_suid_find
    akuisisi_r2_sgid_nano
    akuisisi_r3_sudo_privilege_drop
    akuisisi_r4_sudo_caching
    akuisisi_r5_inputplumber
    akuisisi_r6_cron
    akuisisi_r7_symlink_race
    akuisisi_r8_systemd_timers
    akuisisi_r9_rc_scripts
    echo -e "\n  ${GREEN}${BOLD}✔ Akuisisi fakta selesai.${NC}"
    # ── FASE 2: Inference Engine (Forward Chaining) ──
    inference_engine
    echo -e "  ${GREEN}${BOLD}✔ Proses inferensi forward chaining selesai.${NC}"
    # ── FASE 3: Output / Explanation Facility ──
    tampilkan_detail_fakta
    tampilkan_laporan
    tampilkan_ringkasan
}
main "$@"

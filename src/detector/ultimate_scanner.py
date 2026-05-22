import sys
import math
import pefile
import yara

YARA_RULES = """
rule Evasion_ROR13_Hash {
    meta:
        description = "Detects ROR 13 / ROL 13 used in Metasploit/Cobalt Strike API Hashing"
    strings:
        $ror13_1 = { C1 C? 0D }
        $ror13_2 = { C1 C? 0D 03 ?? } // ror reg, 13 followed by add reg, reg
        
        $peb_x64_1 = { 65 48 8B 04 25 60 00 00 00 } // mov rax, qword ptr gs:[0x60]
        $peb_x86_1 = { 64 8B 0D 30 00 00 00 }       // mov ecx, dword ptr fs:[0x30]
        
    condition:
        any of them
}

rule Suspicious_C2_Strings {
    meta:
        description = "Detects HTTP Beacon/C2 specific strings"
    strings:
        $beacon = "/api/v1/beacon" ascii wide
        $headers = "X-File-Name:" ascii wide
    condition:
        any of them
}
"""

class UltimateStaticScanner:
    def __init__(self, filepath):
        self.filepath = filepath
        self.score = 0
        self.reasons = []
        try:
            self.pe = pefile.PE(filepath)
        except Exception as e:
            print(f"[-] Lỗi đọc file PE: {e}")
            sys.exit(1)

    def scan_yara(self):
        rules = yara.compile(source=YARA_RULES)
        matches = rules.match(self.filepath)
        for match in matches:
            self.score += 40
            self.reasons.append(f"YARA Match: {match.rule} (Phát hiện IOC/Pattern độc hại)")

    def analyze_symbols_and_strings(self):
        with open(self.filepath, "rb") as f:
            data = f.read()
            
            suspicious_symbols = [b"Ror13", b"GetApiAddress", b"GetKernel32Base", b"__readgsqword"]
            for sym in suspicious_symbols:
                if sym in data:
                    self.score += 30
                    self.reasons.append(f"Phát hiện Debug Symbol: {sym.decode()}")

    def analyze_iat_anomalies(self):
        has_loadlibrary = False
        has_getprocaddress = False
        
        if hasattr(self.pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in self.pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        if b"LoadLibrary" in imp.name: has_loadlibrary = True
                        if b"GetProcAddress" in imp.name: has_getprocaddress = True
        
        if not (has_loadlibrary or has_getprocaddress):
            self.score += 20
            self.reasons.append("IAT Anomaly: Không tìm thấy LoadLibrary/GetProcAddress (Có thể dùng Custom Resolver)")

    def run(self):
        print(f"[*] Đang quét tĩnh (v2.0): {self.filepath}")
        self.scan_yara()
        self.analyze_symbols_and_strings()
        self.analyze_iat_anomalies()

        # ... (phần code print kết quả giữ nguyên) ...
        for reason in self.reasons:
            print(f"    -> {reason}")

        # THÊM DÒNG NÀY VÀO CUỐI HÀM RUN:
        # Đóng đối tượng pefile để nhả file handle cho hệ điều hành
        if hasattr(self, 'pe'):
            self.pe.close()

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Sử dụng: python ultimate_scanner.py <file_pe>")
        sys.exit(1)
    
    scanner = UltimateStaticScanner(sys.argv[1])
    scanner.run()
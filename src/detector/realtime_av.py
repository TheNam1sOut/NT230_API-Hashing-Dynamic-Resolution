import os
import sys
import time
import shutil
import winreg
import logging
from winotify import Notification 
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from ultimate_scanner import UltimateStaticScanner

# --- CẤU HÌNH ---
MONITOR_DIR = os.path.join(os.environ['USERPROFILE'], 'Downloads')
QUARANTINE_DIR = os.path.join(os.environ['USERPROFILE'], 'AV_Quarantine')
LOG_FILE = os.path.join(QUARANTINE_DIR, 'av_monitor.log')

if not os.path.exists(QUARANTINE_DIR):
    os.makedirs(QUARANTINE_DIR)

# --- THIẾT LẬP LOGGING ---
logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    encoding='utf-8'
)

def show_popup(title, msg, duration="short"):
    """Hàm hiển thị popup thông báo Windows 10/11"""
    try:
        toast = Notification(
            app_id="Antivirus Engine",
            title=title,
            msg=msg,
            duration=duration
        )
        toast.show()
    except Exception as e:
        logging.error(f"Lỗi khi hiển thị thông báo: {e}")

class AntivirusEventHandler(FileSystemEventHandler):
    
    def process_file(self, file_path):
        if not file_path.lower().endswith('.exe'):
            return

        logging.info(f"AV Engine: Phát hiện file thực thi mới -> {file_path}")
        time.sleep(1.5) # Đợi file ghi xong
        
        try:
            scanner = UltimateStaticScanner(file_path)
            scanner.run()
            
            if scanner.score >= 70:
                log_msg = f"PHÁT HIỆN MÃ ĐỘC! Điểm rủi ro: {scanner.score} -> {file_path}"
                logging.warning(log_msg)
                
                # Gọi Popup cảnh báo
                show_popup(
                    title="Cảnh báo Bảo mật (AV Engine)", 
                    msg=f"Đã chặn mã độc: {os.path.basename(file_path)}", 
                    duration="long"
                )
                
                self.quarantine_file(file_path)
            else:
                logging.info(f"File an toàn (Điểm rủi ro: {scanner.score}), cho phép tồn tại.")
                
        except Exception as e:
            logging.error(f"Lỗi khi quét file: {e}")

    def quarantine_file(self, file_path):
        filename = os.path.basename(file_path)
        quarantine_path = os.path.join(QUARANTINE_DIR, f"{filename}.locked")
        
        max_retries = 5
        for attempt in range(max_retries):
            try:
                shutil.move(file_path, quarantine_path)
                logging.info(f"ĐÃ CÁCH LY THÀNH CÔNG: {quarantine_path}")
                
                show_popup(
                    title="Đã cách ly an toàn", 
                    msg="File đã được chuyển đến thư mục Quarantine."
                )
                return 
                
            except PermissionError:
                logging.warning(f"Thử cách ly lại lần {attempt + 1}/{max_retries} (Tiến trình khác đang giữ file)...")
                time.sleep(2) 
            except Exception as e:
                logging.error(f"Không thể cách ly file: {e}")
                return
                
        logging.error(f"THẤT BẠI: File vẫn bị khóa sau {max_retries} lần thử.")

    def on_created(self, event):
        if not event.is_directory:
            self.process_file(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.process_file(event.dest_path)

def set_autostart():
    script_path = os.path.abspath(sys.argv[0])
    pythonw_path = sys.executable.replace("python.exe", "pythonw.exe")
    run_command = f'"{pythonw_path}" "{script_path}"'

    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(key, "ApiEvasionAVMonitor", 0, winreg.REG_SZ, run_command)
        winreg.CloseKey(key)
        print("[+] Đã cấu hình AV tự động chạy ngầm cùng Windows (Registry Autorun).")
    except Exception as e:
        print(f"[-] Lỗi khi thiết lập Autorun: {e}")

if __name__ == "__main__":
    if "--install" in sys.argv:
        print("""
        =========================================
        CÀI ĐẶT REAL-TIME ANTIVIRUS MONITOR
        =========================================
        """)
        set_autostart()
        print("Cài đặt hoàn tất. Hệ thống sẽ tự động giám sát vào lần khởi động tới.")
        print(f"File log được lưu tại: {LOG_FILE}")
        sys.exit(0)

    print(f"[*] AV Monitor Engine đang hoạt động. Giám sát: {MONITOR_DIR}")
    print(f"[*] File log: {LOG_FILE}")
    print("[*] Nhấn Ctrl+C để dừng...\n")
    logging.info(f"AV Monitor Engine khởi động. Giám sát: {MONITOR_DIR}")

    event_handler = AntivirusEventHandler()
    observer = Observer()
    observer.schedule(event_handler, MONITOR_DIR, recursive=True)
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        logging.info("AV Monitor Engine đã bị dừng bởi người dùng.")
    observer.join()
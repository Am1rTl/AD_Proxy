import socket
import threading
import re
import hashlib
import hmac
import argparse
import sys

# --- КОНФИГУРАЦИЯ ПО УМОЛЧАНИЮ ---
SECRET_KEY = b'12345678901234567890123456789012'

# Формат флага: TEAM\d{3}_[A-Z0-9]{32}
FLAG_PATTERN = re.compile(r'TEAM\d{3}_[A-Z0-9]{32}')

# Глобальные переменные (заполняются из аргументов)
LOCAL_HOST = ""
LOCAL_PORT = 0
TARGET_HOST = ""
TARGET_PORT = 0
MIRROR_TEAM_NUM = ""  # Номер команды для зеркалирования

# Хранилище маппинга fake -> real (для расшифровки)
flag_mapping = {}

def generate_fake_flag(real_flag, mirror_team):
    """
    Генерирует fake-флаг в том же формате TEAM###_XXXXXXX
    Использует HMAC-SHA256 для детерминированной генерации
    Подменяет номер команды на mirror_team
    """
    # Используем номер команды для зеркалирования
    team_num = mirror_team
    
    h = hmac.new(SECRET_KEY, real_flag.encode(), hashlib.sha256)
    fake_hash = h.hexdigest().upper()[:32]
    fake_flag = f"TEAM{team_num}_{fake_hash}"
    
    flag_mapping[fake_flag] = real_flag
    return fake_flag

def encrypt_flag(match):
    real_flag = match.group(0)
    
    # Проверяем кэш
    for fake, real in flag_mapping.items():
        if real == real_flag:
            print(f"\n[>>>] ЗАМЕНА (Cache): {real_flag} -> {fake}")
            return fake
    
    fake_flag = generate_fake_flag(real_flag, MIRROR_TEAM_NUM)
    print(f"\n[>>>] ЗАМЕНА (New): {real_flag} -> {fake_flag}")
    return fake_flag

def decrypt_flag(match):
    fake_flag = match.group(0)
    if fake_flag in flag_mapping:
        real_flag = flag_mapping[fake_flag]
        print(f"\n[<<<] РАСШИФРОВКА: {fake_flag} -> {real_flag}")
        return real_flag
    return fake_flag

def fix_content_length(header_data, delta):
    """Обновляет Content-Length если длина тела изменилась"""
    cl_match = re.search(r'(Content-Length:\s*)(\d+)', header_data, re.IGNORECASE)
    if cl_match:
        old_len = int(cl_match.group(2))
        new_len = old_len + delta
        return header_data.replace(cl_match.group(0), f"{cl_match.group(1)}{new_len}")
    return header_data

def forward(src, dst, is_server_response=False, dup_dst=None):
    """
    Пересылает данные.
    dup_dst: сокет для дублирования чистого трафика (только для client -> server)
    """
    while True:
        try:
            data = src.recv(4096)
            if not data:
                break
            
            # 1. Дублирование чистого трафика (Original Flags)
            if dup_dst and not is_server_response:
                try:
                    dup_dst.send(data)
                except Exception as e:
                    print(f"[!] Ошибка отправки на зеркало (Corrupt Prevention): {e}")
            
            # Если основного получателя нет, просто продолжаем вычитывать src, чтобы не забить буфер
            if not dst:
                continue
            
            try:
                text_data = data.decode('utf-8')
            except:
                try:
                    text_data = data.decode('latin1')
                except:
                    dst.send(data)
                    continue
            
            new_text_data = text_data
            
            if is_server_response:
                # Server -> Client: расшифровываем fake флаги обратно в real
                new_text_data = FLAG_PATTERN.sub(decrypt_flag, text_data)
            else:
                # Client -> Server: заменяем real флаги на fake
                new_text_data = FLAG_PATTERN.sub(encrypt_flag, text_data)
            
            if new_text_data != text_data:
                len_delta = len(new_text_data.encode('utf-8')) - len(text_data.encode('utf-8'))
                new_text_data = fix_content_length(new_text_data, len_delta)
            
            dst.send(new_text_data.encode('utf-8'))
            
        except Exception:
            break
    
    src.close()
    if dst:
        dst.close()
    if dup_dst:
        dup_dst.close()

def handle_client(client_socket, dup_addr=None):
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dup_socket = None
    
    # Подключение к основной цели (Encrypted Target)
    connected_main = False
    try:
        server_socket.connect((TARGET_HOST, TARGET_PORT))
        connected_main = True
    except:
        print(f"[!] Target ({TARGET_HOST}:{TARGET_PORT}) недоступен!")
        server_socket = None
    
    # Подключение к сервису для дублирования (Original Target)
    if dup_addr:
        try:
            dup_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            dup_socket.connect(dup_addr)
        except:
            print(f"[!] Не удалось подключиться к Corrupt Prevention сервису {dup_addr}")
            dup_socket = None
    
    if not connected_main and not dup_socket:
        client_socket.close()
        return
    
    t1 = threading.Thread(target=forward, args=(client_socket, server_socket, False, dup_socket))
    t1.start()
    
    if connected_main:
        t2 = threading.Thread(target=forward, args=(server_socket, client_socket, True))
        t2.start()

def parse_arguments():
    parser = argparse.ArgumentParser(
        description='CTF A/D Proxy: Traffic Mirroring & Flag Encryption',
        formatter_class=argparse.RawTextHelpFormatter,
        epilog='''Примеры использования:

# 1. Простое проксирование (зеркалирование на команду 005):
python3 proxy.py -lh 0.0.0.0 -lp 8080 -th 10.10.10.5 -tp 80 -m 005

# 2. Проксирование с защитой от потери флагов:
python3 proxy.py -lh 0.0.0.0 -lp 8080 -th 10.10.10.5 -tp 80 -m 005 -c 127.0.0.1:5000

'''
    )
    
    # Группа настроек слушателя (Input)
    listen_group = parser.add_argument_group('Входящее соединение (Откуда принимаем)')
    listen_group.add_argument('-lh', '--listen-host', default='0.0.0.0',
                            help='IP интерфейса для прослушивания (по умолчанию: 0.0.0.0)')
    listen_group.add_argument('-lp', '--listen-port', type=int, default=8080,
                            help='Порт для прослушивания (по умолчанию: 8080)')
    
    # Группа настроек цели (Output Encrypted)
    target_group = parser.add_argument_group('Целевой сервис (Куда шлем с ШИФРОВАНИЕМ)')
    target_group.add_argument('-th', '--target-host', required=True,
                            help='IP целевого сервиса (например, уязвимый сервис или зеркало)')
    target_group.add_argument('-tp', '--target-port', type=int, required=True,
                            help='Порт целевого сервиса')
    
    # НОВЫЙ обязательный параметр - номер команды для зеркалирования
    target_group.add_argument('-m', '--mirror-team', required=True, metavar='XXX',
                            help='Номер команды для зеркалирования (3 цифры, например: 005 или 123).\n'
                                 'Все флаги будут подменяться на TEAMXXX_...')
    
    # Группа Corrupt Prevention (Output Original)
    dup_group = parser.add_argument_group('Corrupt Prevention (Куда дублируем ОРИГИНАЛ)')
    dup_group.add_argument('-c', '--corrupt-prevention', metavar='HOST:PORT',
                          help='Дублировать трафик на этот адрес БЕЗ шифрования.\n'
                               'Формат: IP:PORT (например, 127.0.0.1:5000)')
    
    return parser.parse_args()

def start_proxy():
    global LOCAL_HOST, LOCAL_PORT, TARGET_HOST, TARGET_PORT, MIRROR_TEAM_NUM
    
    args = parse_arguments()
    
    LOCAL_HOST = args.listen_host
    LOCAL_PORT = args.listen_port
    TARGET_HOST = args.target_host
    TARGET_PORT = args.target_port
    
    # Валидация номера команды для зеркалирования
    mirror_team = args.mirror_team
    if not re.match(r'^\d{3}$', mirror_team):
        print("[!] Ошибка: номер команды должен быть из 3 цифр (например, 005 или 123)")
        sys.exit(1)
    
    MIRROR_TEAM_NUM = mirror_team
    
    dup_addr = None
    if args.corrupt_prevention:
        try:
            parts = args.corrupt_prevention.split(':')
            if len(parts) != 2: raise ValueError
            dup_addr = (parts[0], int(parts[1]))
        except ValueError:
            print("[!] Ошибка формата для -c. Используйте HOST:PORT (например, 127.0.0.1:5000)")
            sys.exit(1)
    
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    try:
        server.bind((LOCAL_HOST, LOCAL_PORT))
    except Exception as e:
        print(f"[!] Не удалось запустить слушателя на {LOCAL_HOST}:{LOCAL_PORT}. Ошибка: {e}")
        sys.exit(1)
    
    server.listen(50)
    
    print(f"\n[*] Proxy запущен!")
    print(f"[*] Входящие: {LOCAL_HOST}:{LOCAL_PORT}")
    print(f"[*] Цель (Enc): {TARGET_HOST}:{TARGET_PORT}")
    print(f"[*] Зеркалирование на команду: TEAM{MIRROR_TEAM_NUM}")
    if dup_addr:
        print(f"[*] Зеркало (Raw): {dup_addr[0]}:{dup_addr[1]}")
    print("-" * 50)
    
    while True:
        try:
            client_sock, addr = server.accept()
            threading.Thread(target=handle_client, args=(client_sock, dup_addr)).start()
        except KeyboardInterrupt:
            print("\n[*] Остановка прокси...")
            break

if __name__ == "__main__":
    start_proxy()


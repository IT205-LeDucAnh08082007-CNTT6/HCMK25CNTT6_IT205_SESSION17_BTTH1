def show_security_menu():
    print("\n============= SECURITY LOG ANALYZER =============")
    print("1. Nhập và làm sạch dữ liệu Log thô")
    print("2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)")
    print("3. Mã hóa địa chỉ IP (Masking)")
    print("4. Đóng hệ thống")
    print("=================================================")

def clean_and_import_logs(raw_data_storage):
    """
    Chức năng 1: Loại bỏ ký tự rác thông qua bảng ánh xạ hiệu năng cao,
    tách các dòng log bằng dấu phân tách và cập nhật vào kho lưu trữ.
    """
    print("\n--- NẠP DỮ LIỆU LOG ---")
    user_input = input("Nhập chuỗi log thô (cách nhau bởi dấu ;): ")
    
    if not user_input.strip():
        print("Lỗi: Dữ liệu log đầu vào không được để trống!")
        return

    garbage_chars = "!@#$"
    deletion_table = str.maketrans("", "", garbage_chars)
    cleaned_string = user_input.translate(deletion_table)
    
    split_segments = cleaned_string.split(";")
    
    raw_data_storage.clear()
    for segment in split_segments:
        normalized_log = segment.strip()
        if normalized_log:
            raw_data_storage.append(normalized_log)
            
    print(f"Đã làm sạch và lưu {len(raw_data_storage)} dòng log vào hệ thống.")

def filter_high_alerts(raw_data_storage, processed_storage):
    """
    Chức năng 2: Sử dụng List Comprehension để trích xuất các dòng nhật ký 
    nguy hiểm có chứa từ khóa ERROR hoặc CRITICAL không phân biệt hoa thường.
    """
    print("\n--- LỌC CẢNH BÁO ---")
    if not raw_data_storage:
        print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1")
        return

    filtered_results = [
        log for log in raw_data_storage 
        if "error" in log.lower() or "critical" in log.lower()
    ]
    
    processed_storage.clear()
    processed_storage.extend(filtered_results)
    
    if not processed_storage:
        print("Không tìm thấy cảnh báo nguy hiểm nào ở mức độ ERROR hoặc CRITICAL.")
        return
        
    print(f"Tìm thấy {len(processed_storage)} cảnh báo nguy hiểm:")
    for log in processed_storage:
        print(f"- {log}")

def mask_ip_addresses(processed_storage):
    """
    Chức năng 3: Phân tích cú pháp chuỗi, nhận diện cấu trúc địa chỉ IP 
    và tiến hành mã hóa bảo mật hai phân đoạn cuối của IP sang định dạng hình sao.
    """
    print("\n--- MÃ HÓA IP ---")
    if not processed_storage:
        print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1")
        return []

    masked_log_output = []
    
    for log_line in processed_storage:
        words = log_line.split()
        modified_words = []
        
        for word in words:
            if "." in word and word.replace(".", "").isdigit():
                ip_segments = word.split(".")
                if len(ip_segments) == 4:
                    ip_segments[2] = "*"
                    ip_segments[3] = "*"
                    masked_ip = ".".join(ip_segments)
                    modified_words.append(masked_ip)
                else:
                    modified_words.append(word)
            else:
                modified_words.append(word)
                
        masked_log_line = " ".join(modified_words)
        masked_log_output.append(masked_log_line)
        
    print("Báo cáo log an toàn:")
    for i, secure_log in enumerate(masked_log_output, start=1):
        print(f"{i}. {secure_log}")
        
    return masked_log_output

def main():
    """
    Luồng điều khiển trung tâm quản lý toàn bộ hệ thống Security Log Analyzer.
    """
    raw_logs = []
    processed_logs = []
    
    while True:
        show_security_menu()
        choice = input("Chọn chức năng (1-4): ").strip()
        
        match choice:
            case "1":
                clean_and_import_logs(raw_logs)
            case "2":
                filter_high_alerts(raw_logs, processed_logs)
            case "3":
                mask_ip_addresses(processed_logs)
            case "4":
                print("Đang đóng hệ thống giám sát. Cảm ơn kỹ sư!")
                break
            case _:
                print("Lựa chọn không hợp lệ! Vui lòng nhập số từ 1 đến 4.")

main()
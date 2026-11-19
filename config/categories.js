// Danh mục NHÓM THIẾT BỊ dùng cho thống kê và ghi giờ sử dụng theo nhóm.
//
// - Thiết bị chưa được Admin gán nhóm sẽ được TỰ NHẬN DIỆN theo tên (không phân biệt dấu,
//   hoa/thường). Ví dụ "Máy thở Hamilton C3" -> Máy thở; "Monitor theo dõi 5 thông số" -> Monitor.
// - Admin có thể chọn nhóm khác trong form "Chỉnh sửa thiết bị" (ưu tiên hơn tự nhận diện).
// - Thứ tự trong danh sách là thứ tự ưu tiên khi nhận diện: nhóm đứng trước được xét trước
//   (vd "Máy thở oxy dòng cao" khớp "Máy thở" trước "Oxy").
// - Muốn thêm nhóm mới: thêm 1 dòng { key, label, icon, keywords } (key viết thường, không dấu,
//   không trùng). keywords viết KHÔNG DẤU, chữ thường; khớp theo TỪ trọn vẹn
//   (vd 'may tho' không khớp "máy thổi"). Thêm dấu * ở cuối để khớp phần đầu từ (vd 'endoscop*').
//
// icon: tên biểu tượng Font Awesome (https://fontawesome.com/icons)

module.exports = [
    { key: 'may_tho', label: 'Máy thở', icon: 'fa-lungs', keywords: ['may tho', 'ventilator', 'tho may', 'hfnc', 'cpap', 'bipap'] },
    { key: 'may_gay_me', label: 'Máy gây mê', icon: 'fa-mask-ventilator', keywords: ['gay me', 'may me', 'anesthesia', 'anaesthesia'] },
    { key: 'monitor', label: 'Monitor theo dõi', icon: 'fa-heart-pulse', keywords: ['monitor', 'theo doi benh nhan', 'may theo doi', 'spo2', 'monitoring'] },
    { key: 'giuong', label: 'Giường bệnh', icon: 'fa-bed', keywords: ['giuong'] },
    { key: 'bom_tiem', label: 'Bơm tiêm điện', icon: 'fa-syringe', keywords: ['bom tiem', 'syringe pump'] },
    { key: 'truyen_dich', label: 'Máy truyền dịch', icon: 'fa-droplet', keywords: ['truyen dich', 'infusion', 'bom truyen'] },
    { key: 'soc_dien', label: 'Máy sốc điện / phá rung', icon: 'fa-bolt', keywords: ['soc dien', 'pha rung', 'defibrillator', 'khu rung'] },
    { key: 'dien_tim', label: 'Máy điện tim', icon: 'fa-wave-square', keywords: ['dien tim', 'ecg', 'ekg', 'holter'] },
    { key: 'sieu_am', label: 'Máy siêu âm', icon: 'fa-wave-square', keywords: ['sieu am', 'ultrasound', 'doppler'] },
    { key: 'cdha', label: 'X-quang / CT / MRI', icon: 'fa-x-ray', keywords: ['x-quang', 'x quang', 'xquang', 'x-ray', 'chup ct', 'cat lop', 'ct scan', 'mri', 'cong huong tu', 'c-arm', 'c arm', 'chup mach', 'dsa', 'mammo*'] },
    { key: 'noi_soi', label: 'Hệ thống nội soi', icon: 'fa-video', keywords: ['noi soi', 'endoscop*'] },
    { key: 'loc_mau', label: 'Lọc máu / Chạy thận', icon: 'fa-filter', keywords: ['loc mau', 'chay than', 'than nhan tao', 'dialysis', 'cvvh', 'crrt', 'hemodialysis', 'chay may than'] },
    { key: 'hut', label: 'Máy hút', icon: 'fa-wind', keywords: ['may hut', 'hut dich', 'hut dam', 'suction'] },
    { key: 'dao_mo', label: 'Dao mổ điện', icon: 'fa-bolt-lightning', keywords: ['dao mo', 'dao dien', 'electrosurg*', 'dot dien'] },
    { key: 'den_ban_mo', label: 'Đèn / Bàn mổ', icon: 'fa-lightbulb', keywords: ['den mo', 'ban mo', 'den phau thuat', 'den kham', 'den dat noi khi quan'] },
    { key: 'xet_nghiem', label: 'Máy xét nghiệm', icon: 'fa-flask', keywords: ['xet nghiem', 'sinh hoa', 'huyet hoc', 'mien dich', 'khi mau', 'dien giai', 'phan tich', 'ly tam', 'kinh hien vi'] },
    { key: 'tiet_trung', label: 'Tiệt trùng / Khử khuẩn', icon: 'fa-shield-virus', keywords: ['tiet trung', 'khu khuan', 'autoclave', 'hap uot', 'say kho'] },
    { key: 'oxy', label: 'Oxy / Khí y tế', icon: 'fa-wind', keywords: ['oxy', 'oxygen', 'tao oxy', 'khi y te', 'binh khi'] },
    { key: 'tap_vltl', label: 'Phục hồi chức năng', icon: 'fa-person-walking', keywords: ['vat ly tri lieu', 'phuc hoi chuc nang', 'dien xung', 'song ngan', 'keo gian'] },
    { key: 'xe_lan_cang', label: 'Xe lăn / Cáng / Xe đẩy', icon: 'fa-wheelchair', keywords: ['xe lan', 'cang', 'xe day', 'xe tiem'] },
    { key: 'khac', label: 'Khác', icon: 'fa-box', keywords: [] }
];

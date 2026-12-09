// =====================================================================
// MÔ HÌNH ƯỚC TÍNH GIỜ SỬ DỤNG MÁY THỞ
// Dùng để điền số giờ cho những ngày Khoa CHƯA ghi nhận. Mọi giá trị điền theo mô hình
// đều được đánh dấu estimated = true và tách riêng trong báo cáo ("Giờ ước tính").
// Khi Khoa ghi tay / ghi bù cho ngày đó, số ước tính được thay bằng số thực tế.
//
// CÔNG THỨC (cho 1 máy, 1 ngày):
//     Giờ dùng = Có dùng hay không (theo kiểu hoạt động của khoa) × Số giờ dùng trong ngày
//   - "Có dùng hay không" sinh theo 1 trong 3 kiểu:
//       daily       : mỗi ngày máy được dùng với xác suất p (ngày làm việc / ngày nghỉ khác nhau)
//       episodes    : mỗi người bệnh thở liên tục [a..b] ngày, giữa 2 người bệnh máy nghỉ [c..d] ngày
//       monthlyDays : mỗi tháng máy được dùng [a..b] ngày, chia thành các đợt [c..d] ngày liên tiếp
//   - "Số giờ dùng trong ngày" lấy ngẫu nhiên theo phân bố tam giác [thấp nhất, cao nhất, hay gặp nhất],
//     làm tròn 0,5 giờ.
//   Kỳ vọng giờ/tháng của 1 máy ≈ Số ngày dùng trung bình/tháng × Số giờ hay gặp nhất.
//
// Số ngẫu nhiên được "gieo" theo số serial của máy nên chạy lại luôn ra cùng một kết quả.
// Muốn chỉnh mô hình: sửa các thông số dưới đây (đơn vị: ngày, giờ, xác suất 0..1).
// =====================================================================
module.exports = {
    version: '2026-12',
    hoursStep: 0.5,
    loggedBy: 'uoc-tinh',

    // Ngày nghỉ lễ 2026 (mổ phiên giảm -> hậu phẫu ít dùng máy hơn, tính như ngày nghỉ)
    holidays: [
        '2026-01-01',
        '2026-02-14', '2026-02-15', '2026-02-16', '2026-02-17', '2026-02-18', '2026-02-19', '2026-02-20', '2026-02-21', '2026-02-22',
        '2026-04-26', '2026-04-27', '2026-04-30', '2026-05-01',
        '2026-08-31', '2026-09-01', '2026-09-02'
    ],

    // Phân loại máy: 'invasive' = máy thở xâm nhập; 'lowflow' = máy thở không xâm nhập / dòng thấp (BiPAP, HFNC...)
    subtypes: {
        invasive: 'Máy thở xâm nhập',
        lowflow: 'Máy thở không xâm nhập / dòng thấp (BiPAP, HFNC)'
    },

    profiles: [
        {
            key: 'hau_phau',
            label: 'Phòng hậu phẫu – Khoa PTGMHS',
            departments: ['phau_thuat_gmhs'],
            basis: 'Thở máy sau mổ não / mổ tim cho tới khi người bệnh tự thở được (ước tính 8–12 giờ/ca); hầu như ngày nào cũng có ca, ngày nghỉ và lễ ít mổ phiên hơn. Ca nặng không tự thở được thì chuyển khoa Hồi sức.',
            invasive: { mode: 'daily', pWorkday: 0.65, pOffday: 0.30, hours: [8, 12, 10] },
            lowflow: { mode: 'daily', pWorkday: 0.40, pOffday: 0.20, hours: [3, 5, 4] }
        },
        {
            key: 'cbcc',
            label: 'Khoa Điều trị cán bộ cao cấp',
            departments: ['dieu_tri_cbcc'],
            basis: 'Mỗi máy dùng nhiều nhất khoảng 5–6 ngày/tháng, mỗi lần 8–12 giờ (máy dòng thấp 3–5 giờ). Ca nặng chuyển ICU.',
            invasive: { mode: 'monthlyDays', daysPerMonth: [5, 6], episodeDays: [1, 2], hours: [8, 12, 10] },
            lowflow: { mode: 'monthlyDays', daysPerMonth: [5, 6], episodeDays: [1, 2], hours: [3, 5, 4] }
        },
        {
            key: 'cap_cuu',
            label: 'Khoa Cấp cứu',
            departments: ['cap_cuu'],
            basis: 'Người bệnh tiếp nhận từ bên ngoài, thở 1–3 ngày, không tiến triển thì chuyển ICU; lượng bệnh nhân đông nên máy nghỉ ngắn (1–4 ngày) giữa các ca. Thở 8–12 giờ/ngày (máy dòng thấp 3–5 giờ).',
            invasive: { mode: 'episodes', episodeDays: [1, 3], gapDays: [1, 4], hours: [8, 12, 10] },
            lowflow: { mode: 'episodes', episodeDays: [1, 3], gapDays: [1, 4], hours: [3, 5, 4] }
        },
        {
            key: 'phong_cc_tai_khoa',
            label: 'Các khoa có phòng cấp cứu tại khoa (Ngoại/Nội thần kinh, Thận, Hô hấp, Tim mạch, Điều trị theo yêu cầu...)',
            departments: '*', // mọi khoa còn lại
            basis: 'Bệnh nặng tại khoa hoặc từ hậu phẫu chuyển lên: thở 1–3 ngày, không tiến triển thì chuyển ICU; giữa các ca máy nghỉ 3–8 ngày. Thở 8–12 giờ/ngày (máy dòng thấp 3–5 giờ).',
            invasive: { mode: 'episodes', episodeDays: [1, 3], gapDays: [3, 8], hours: [8, 12, 10] },
            lowflow: { mode: 'episodes', episodeDays: [1, 3], gapDays: [3, 8], hours: [3, 5, 4] }
        }
    ],

    // Khoa không ước tính (Khoa tự ghi đầy đủ)
    excludeDepartments: ['icu'],

    sources: [
        'Gợi ý của bộ phận quản lý thiết bị y tế bệnh viện về thực tế sử dụng máy thở tại từng khoa (2026).',
        'Lima CA và cs. (2019), Impact of fast-track management on adult cardiac surgery: thời gian thở máy trung bình sau mổ tim 8 giờ 43 phút (fast-track) đến 15 giờ 48 phút (thường quy). https://www.ncbi.nlm.nih.gov/pmc/articles/PMC7005967/',
        'Burns KEA và cs. (2021, JAMA), 1.504 bệnh nhân hồi sức tại 142 ICU: trung vị thời gian thở máy xâm nhập 4,1 ngày. https://jamanetwork.com/journals/jama/fullarticle/2777716'
    ]
};

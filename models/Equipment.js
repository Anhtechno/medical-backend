const mongoose = require('mongoose');

const equipmentSchema = new mongoose.Schema({
    name: { type: String, required: true },
    serial: { type: String, required: true, unique: true },
    manufacturer: String, accessories: String, year: String, status: String,
    description: String, image: String, department: { type: String, required: true },
    // Nhóm thiết bị (máy thở, monitor, giường...). Để trống = tự nhận diện theo tên (xem config/categories.js)
    category: { type: String, default: '' },
    // Phân loại chi tiết trong nhóm (vd máy thở: 'invasive' = xâm nhập, 'lowflow' = không xâm nhập / dòng thấp)
    subtype: { type: String, default: '' },
    // Kiểm định (số giấy chứng nhận, ngày kiểm định, hạn kiểm định — dạng YYYY-MM-DD)
    inspection: { number: String, date: String, expiry: String },
    // Đánh dấu thiết bị được nhập hàng loạt từ nguồn nào (vd 'bhyt-2026') — để đối chiếu / hoàn tác
    importedFrom: { type: String, default: '' },

    dailyUsage: { type: Number, default: 0, min: 0, max: 24 },
    lastLogDate: { type: String, default: '' }, // Lưu ngày cập nhật cuối (dạng YYYY-MM-DD)
    usageHistory: [{ // Mảng lưu lịch sử dùng để tính báo cáo
        date: String, // YYYY-MM-DD (giờ VN)
        hours: Number,
        backfilled: { type: Boolean, default: false }, // true nếu được ghi bù sau ngày đó
        loggedBy: String,
        loggedAt: Date,
        // true = số giờ ƯỚC TÍNH theo mô hình (config/ventilatorModel.js), chưa phải số liệu Khoa ghi nhận.
        // Khi Khoa ghi tay / ghi bù cho ngày đó, giá trị ước tính được thay và cờ này về false.
        estimated: { type: Boolean, default: false }
    }]
});
const Equipment = mongoose.models.Equipment || mongoose.model('Equipment', equipmentSchema);

module.exports = Equipment;

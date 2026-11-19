const mongoose = require('mongoose');

const equipmentSchema = new mongoose.Schema({
    name: { type: String, required: true },
    serial: { type: String, required: true, unique: true },
    manufacturer: String, accessories: String, year: String, status: String,
    description: String, image: String, department: { type: String, required: true },
    // Nhóm thiết bị (máy thở, monitor, giường...). Để trống = tự nhận diện theo tên (xem config/categories.js)
    category: { type: String, default: '' },

    dailyUsage: { type: Number, default: 0, min: 0, max: 24 },
    lastLogDate: { type: String, default: '' }, // Lưu ngày cập nhật cuối (dạng YYYY-MM-DD)
    usageHistory: [{ // Mảng lưu lịch sử dùng để tính báo cáo
        date: String, // YYYY-MM-DD (giờ VN)
        hours: Number,
        backfilled: { type: Boolean, default: false }, // true nếu được ghi bù sau ngày đó
        loggedBy: String,
        loggedAt: Date
    }]
});
const Equipment = mongoose.models.Equipment || mongoose.model('Equipment', equipmentSchema);

module.exports = Equipment;

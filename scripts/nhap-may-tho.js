// =====================================================================
// NHẬP MÁY THỞ (từ file BHYT 2026) + ĐIỀN GIỜ SỬ DỤNG ƯỚC TÍNH
//
// Cách chạy (trong thư mục dự án, máy có file .env chứa MONGODB_URI):
//   node scripts/nhap-may-tho.js              -> CHẠY THỬ: chỉ in ra sẽ làm gì, KHÔNG ghi gì
//   node scripts/nhap-may-tho.js --ghi        -> GHI THẬT vào cơ sở dữ liệu
//   node scripts/nhap-may-tho.js --hoan-tac   -> (chạy thử) xem nếu hoàn tác thì xóa gì
//   node scripts/nhap-may-tho.js --hoan-tac --ghi -> HOÀN TÁC: xóa toàn bộ giờ ước tính và các máy
//                                                  đã nhập (chỉ máy chưa có số liệu thật / sự cố / bảo trì)
// Tùy chọn: --den=2026-12-08  (điền ước tính đến ngày này; mặc định là hôm qua)
//
// Nguyên tắc an toàn:
//  - Không thêm trùng: máy đã có (so khớp số serial, bỏ khoảng trắng, không phân biệt hoa/thường) thì bỏ qua.
//  - Bỏ qua khoa HSTC-CĐ (icu) — khoa đã đủ máy và tự ghi giờ.
//  - Chỉ điền giờ cho những ngày CHƯA có số liệu; không bao giờ ghi đè số liệu Khoa đã nhập.
//  - Mọi giờ điền thêm đều gắn cờ "ước tính" (estimated) và tách riêng trong báo cáo.
// =====================================================================
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '..', '.env') });
const crypto = require('crypto');
const mongoose = require('mongoose');

const Equipment = require('../models/Equipment');
const Incident = require('../models/Incident');
const Maintenance = require('../models/Maintenance');
const departments = require('../data/departments');
const cfg = require('../config/usage');
const MODEL = require('../config/ventilatorModel');
const { todayVN, addDays, startInstant, createdDateOf } = require('../utils/dateVN');
const { effectiveCategory } = require('../utils/category');
const { estimateSeries } = require('../utils/usageEstimate');
const SOURCE = require('../data/ventilators-2026.json');

const IMPORT_TAG = 'bhyt-2026';
const args = process.argv.slice(2);
const WRITE = args.includes('--ghi');
const UNDO = args.includes('--hoan-tac');
const endArg = (args.find(a => a.startsWith('--den=')) || '').split('=')[1];

const normSerial = (s) => String(s || '').toUpperCase().replace(/^THO\.\d\./, '').replace(/\s+/g, '');
const vnToIso = (s) => (s && /^\d{2}\/\d{2}\/\d{4}$/.test(s)) ? s.split('/').reverse().join('-') : (s || '');
const pad = (s, n) => String(s).padEnd(n);
const fmt = (n) => Number(n || 0).toLocaleString('vi-VN', { maximumFractionDigits: 1 });
// ObjectId có mốc thời gian = ngày bắt đầu áp dụng phần mềm (để hệ thống coi máy có từ 01/01/2026)
function objectIdAt(dateStr) {
    const sec = Math.floor(startInstant(dateStr).getTime() / 1000);
    return new mongoose.Types.ObjectId(sec.toString(16).padStart(8, '0') + crypto.randomBytes(8).toString('hex'));
}
function guessSubtype(eq) {
    if (eq.subtype === 'invasive' || eq.subtype === 'lowflow') return eq.subtype;
    return /bipap|cpap|hfnc|airvo|high ?flow|dòng thấp|dong thap|không xâm nhập|khong xam nhap/i.test(eq.name || '') ? 'lowflow' : 'invasive';
}
function describe(d) {
    const parts = [
        `Model: ${d.model}`, `Nước SX: ${d.country}`, d.yearMade ? `Năm SX: ${d.yearMade}` : null,
        d.bhytId ? `Mã thiết bị BHYT: ${d.bhytId}` : null, `Mã máy đăng tải: ${d.uploadCode}`,
        d.inspection ? `Kiểm định: ${d.inspection.number} (ngày ${d.inspection.date}, hạn ${d.inspection.expiry})` : 'Kiểm định: chưa có thông tin',
        d.funding ? `Nguồn: ${d.funding}` : null,
        `Nhập từ "Danh sách TBYT tải lên cổng bảo hiểm 2026" (dòng ${d.excelRows.join(', ')}; khoa ghi trong file: ${d.sourceDept})`
    ];
    return parts.filter(Boolean).join(' · ');
}

async function importDevices() {
    console.log('\n=== BƯỚC 1: THÊM MÁY THỞ VÀO HỆ THỐNG ===');
    const existing = await Equipment.find({}).select('serial department name').lean();
    const bySerial = new Map(existing.map(e => [normSerial(e.serial), e]));
    const toInsert = [], skipped = [];
    for (const d of SOURCE.devices) {
        if (MODEL.excludeDepartments.includes(d.department)) continue;
        const found = bySerial.get(normSerial(d.serial));
        if (found) { skipped.push({ d, found }); continue; }
        toInsert.push({
            _id: objectIdAt(cfg.GO_LIVE_DATE),
            name: d.name, serial: d.serial, manufacturer: d.manufacturer, year: d.year,
            status: 'active', department: d.department, category: 'may_tho', subtype: d.type,
            inspection: d.inspection ? { number: d.inspection.number, date: vnToIso(d.inspection.date), expiry: vnToIso(d.inspection.expiry) } : undefined,
            description: describe(d), accessories: '', importedFrom: IMPORT_TAG
        });
    }
    const byDept = {};
    toInsert.forEach(x => { byDept[x.department] = (byDept[x.department] || 0) + 1; });
    Object.entries(byDept).forEach(([k, n]) => console.log(`  + ${pad(departments[k] || k, 45)} ${n} máy`));
    skipped.forEach(({ d, found }) => console.log(`  = Đã có, bỏ qua: ${d.name} (${d.serial}) — đang ở ${departments[found.department] || found.department}`));
    console.log(`  Tổng: thêm mới ${toInsert.length} máy, bỏ qua ${skipped.length} máy đã có.`);
    if (WRITE && toInsert.length) {
        await Equipment.insertMany(toInsert, { ordered: false });
        console.log('  ✔ Đã ghi các máy mới vào cơ sở dữ liệu.');
    }
    return toInsert;
}

async function fillEstimates(newDevices) {
    const to = endArg || addDays(todayVN(), -1);
    console.log(`\n=== BƯỚC 2: ĐIỀN GIỜ SỬ DỤNG ƯỚC TÍNH (${cfg.GO_LIVE_DATE} → ${to}) ===`);
    console.log('  Chỉ điền ngày còn trống, gắn cờ "ước tính". Không đụng tới số liệu Khoa đã nhập.');
    const all = await Equipment.find({ department: { $nin: MODEL.excludeDepartments } })
        .select('name serial department status category subtype usageHistory lastLogDate').lean();
    // Khi chạy thử, các máy mới chưa có trong CSDL -> đưa vào để xem trước
    const candidates = WRITE ? all : all.concat(newDevices.map(x => ({ ...x, usageHistory: [] })));
    const vents = candidates.filter(eq => effectiveCategory(eq) === 'may_tho' && eq.status !== 'inactive');
    const stats = {};
    let totalDays = 0, totalHours = 0;
    const now = new Date();
    for (const eq of vents) {
        const start = [cfg.GO_LIVE_DATE, createdDateOf(eq)].sort().pop();
        if (start > to) continue;
        const subtype = guessSubtype(eq);
        const series = estimateSeries({ serial: normSerial(eq.serial), department: eq.department, subtype, start, from: start, to });
        const have = new Set((eq.usageHistory || []).map(h => h.date));
        const entries = [];
        for (const [date, hours] of series) {
            if (have.has(date)) continue;
            entries.push({ date, hours, backfilled: true, loggedBy: MODEL.loggedBy, loggedAt: now, estimated: true });
        }
        const s = stats[eq.department] = stats[eq.department] || { devices: 0, days: 0, hours: 0, kept: 0 };
        s.devices++; s.days += entries.length; s.hours += entries.reduce((a, b) => a + b.hours, 0); s.kept += have.size;
        totalDays += entries.length; totalHours += entries.reduce((a, b) => a + b.hours, 0);
        if (WRITE && entries.length) {
            const latest = entries[entries.length - 1];
            const update = { $push: { usageHistory: { $each: entries } } };
            if (latest.date > (eq.lastLogDate || '')) update.$set = { lastLogDate: latest.date, dailyUsage: latest.hours };
            await Equipment.updateOne({ _id: eq._id }, update);
        }
    }
    Object.entries(stats).forEach(([k, s]) => console.log(`  ~ ${pad(departments[k] || k, 45)} ${pad(s.devices + ' máy', 8)} điền ${pad(fmt(s.days) + ' ngày', 12)} = ${pad(fmt(s.hours) + ' giờ', 12)} (giữ nguyên ${fmt(s.kept)} ngày đã có số liệu)`));
    console.log(`  Tổng: ${vents.length} máy thở, điền ${fmt(totalDays)} ngày, ${fmt(totalHours)} giờ ước tính.`);
    if (WRITE) console.log('  ✔ Đã ghi giờ ước tính vào cơ sở dữ liệu.');
}

async function undo() {
    console.log('\n=== HOÀN TÁC ===');
    const withEst = await Equipment.find({ 'usageHistory.estimated': true }).select('_id name usageHistory').lean();
    const estCount = withEst.reduce((a, e) => a + e.usageHistory.filter(h => h.estimated).length, 0);
    console.log(`  - Xóa ${fmt(estCount)} ngày giờ ƯỚC TÍNH trên ${withEst.length} thiết bị.`);
    const imported = await Equipment.find({ importedFrom: IMPORT_TAG }).select('_id name serial usageHistory').lean();
    const removable = [];
    for (const eq of imported) {
        const realData = (eq.usageHistory || []).some(h => !h.estimated);
        const linked = (await Incident.countDocuments({ equipmentId: eq._id })) + (await Maintenance.countDocuments({ equipmentId: eq._id }));
        if (realData || linked) console.log(`  = Giữ lại ${eq.name} (${eq.serial}): đã có số liệu thật / sự cố / bảo trì.`);
        else removable.push(eq);
    }
    console.log(`  - Xóa ${removable.length}/${imported.length} máy đã nhập từ file BHYT 2026.`);
    if (WRITE) {
        await Equipment.updateMany({ 'usageHistory.estimated': true }, { $pull: { usageHistory: { estimated: true } } });
        if (removable.length) await Equipment.deleteMany({ _id: { $in: removable.map(e => e._id) } });
        console.log('  ✔ Đã hoàn tác.');
    }
}

async function main() {
    if (!process.env.MONGODB_URI) throw new Error('Không tìm thấy MONGODB_URI trong file .env');
    console.log(WRITE ? '*** CHẾ ĐỘ GHI THẬT ***' : '*** CHẠY THỬ — không ghi gì vào cơ sở dữ liệu. Thêm --ghi để ghi thật. ***');
    await mongoose.connect(process.env.MONGODB_URI);
    try {
        if (UNDO) await undo();
        else { const added = await importDevices(); await fillEstimates(added); }
    } finally {
        await mongoose.disconnect();
    }
    console.log(WRITE ? '\nHoàn tất.' : '\nChạy thử xong. Nếu kết quả đúng, chạy lại kèm --ghi để ghi thật.');
}

if (require.main === module) {
    main().catch(err => { console.error('\n!!! LỖI:', err.message); process.exit(1); });
}
module.exports = { main, normSerial, guessSubtype };

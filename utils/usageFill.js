// Dùng chung cho các kiểu GHI GIỜ SỬ DỤNG HÀNG LOẠT (một thiết bị nhiều ngày, cả khoa, theo nhóm).
const cfg = require('../config/usage');
const { todayVN, addDays, isValidDateStr, createdDateOf } = require('./dateVN');

const VALID_MODES = ['all', 'no_sun', 'weekdays'];
const fmtVN = (d) => d.split('-').reverse().join('/');

// Kiểm tra khoảng ngày + kiểu ngày, trả về { dates } hoặc { error }
//  mode: 'all' (mọi ngày) | 'no_sun' (bỏ Chủ nhật) | 'weekdays' (chỉ thứ 2 - thứ 6)
function resolveDates({ from, to, mode = 'all' }, role) {
    const today = todayVN();
    if (!VALID_MODES.includes(mode)) return { error: 'Kiểu ngày không hợp lệ.' };
    if (!isValidDateStr(from) || !isValidDateStr(to)) return { error: 'Vui lòng chọn khoảng ngày hợp lệ.' };
    if (from > to) return { error: 'Ngày bắt đầu phải trước hoặc bằng ngày kết thúc.' };
    if (to > today) return { error: 'Không thể ghi giờ sử dụng cho ngày chưa đến.' };
    if (from < cfg.GO_LIVE_DATE && role !== 'admin') {
        return { error: `Chỉ được ghi từ ngày ${fmtVN(cfg.GO_LIVE_DATE)} (thời điểm bắt đầu áp dụng phần mềm).` };
    }
    const dates = [];
    for (let d = from; d <= to; d = addDays(d, 1)) {
        const dow = new Date(d + 'T00:00:00Z').getUTCDay(); // 0 = Chủ nhật, 6 = Thứ bảy
        if (mode === 'no_sun' && dow === 0) continue;
        if (mode === 'weekdays' && (dow === 0 || dow === 6)) continue;
        dates.push(d);
    }
    return { dates };
}

// Số giờ hợp lệ 0..24 (làm tròn 2 chữ số) hoặc null nếu không hợp lệ
function parseHours(hours) {
    if (hours === undefined || hours === null || hours === '') return null;
    const h = Number(hours);
    if (!Number.isFinite(h) || h < 0 || h > 24) return null;
    return Math.round(h * 100) / 100;
}

function newSummary() {
    return { devices: 0, newDays: 0, overwrittenDays: 0, replacedEstimates: 0, skippedExisting: 0, skippedBeforeCreation: 0 };
}

// Ghi `value` giờ cho thiết bị `eq` vào các ngày `dates`.
//  - overwrite=false: chỉ điền ngày CHƯA có số liệu
//  - Ngày trước khi thiết bị được thêm vào hệ thống thì bỏ qua (không tính là "thiếu")
//  - dryRun=true: chỉ đếm, không thay đổi dữ liệu
// Trả về true nếu thiết bị có thay đổi (cần save).
function fillDevice(eq, dates, value, { overwrite = false, dryRun = false, username = '' }, summary) {
    const today = todayVN();
    const created = createdDateOf(eq);
    if (!eq.usageHistory) eq.usageHistory = [];
    const byDate = new Map(eq.usageHistory.map(x => [x.date, x]));
    const now = new Date();
    let latest = null;
    for (const date of dates) {
        if (date < created) { summary.skippedBeforeCreation++; continue; }
        const existing = byDate.get(date);
        // Số ƯỚC TÍNH luôn được thay bằng số liệu Khoa nhập; số liệu thật chỉ bị thay khi chọn "ghi đè"
        if (existing && !overwrite && !existing.estimated) { summary.skippedExisting++; continue; }
        const wasEstimate = !!(existing && existing.estimated);
        if (!dryRun) {
            if (existing) {
                existing.hours = value; existing.backfilled = date < today;
                existing.loggedBy = username; existing.loggedAt = now; existing.estimated = false;
            } else {
                eq.usageHistory.push({ date, hours: value, backfilled: date < today, loggedBy: username, loggedAt: now, estimated: false });
            }
        }
        if (wasEstimate) summary.replacedEstimates++;
        else if (existing) summary.overwrittenDays++;
        else summary.newDays++;
        latest = date;
    }
    if (!dryRun && latest) {
        // Giá trị "hiện tại" (thanh hôm nay) chỉ đổi khi ghi cho ngày mới nhất
        if (latest >= (eq.lastLogDate || '')) { eq.dailyUsage = value; eq.lastLogDate = latest; }
        return true;
    }
    return false;
}

module.exports = { resolveDates, parseHours, fillDevice, newSummary, VALID_MODES, fmtVN };

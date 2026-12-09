// =================================================================
// GIỜ SỬ DỤNG THIẾT BỊ: GHI THEO NHÓM & BÁO CÁO XEM LẠI
// =================================================================
const express = require('express');
const router = express.Router();
const Equipment = require('../models/Equipment');
const departments = require('../data/departments');
const { authenticateToken } = require('../middleware/auth');
const cfg = require('../config/usage');
const { todayVN, addDays, diffDays, isValidDateStr, createdDateOf, weekStartOf, weekLabel } = require('../utils/dateVN');
const { isLocked } = require('../utils/usageStatus');
const { effectiveCategory, CATEGORY_MAP, OTHER } = require('../utils/category');
const { resolveDates, parseHours, fillDevice, newSummary, fmtVN } = require('../utils/usageFill');
const { describeModel } = require('../utils/usageEstimate');

const isObjectId = (v) => /^[a-f0-9]{24}$/i.test(String(v || ''));
const byNameVi = (a, b) => String(a.name || '').localeCompare(String(b.name || ''), 'vi');
const CATEGORY_ORDER = Object.keys(CATEGORY_MAP);
const byCategoryThenName = (a, b) =>
    (CATEGORY_ORDER.indexOf(a.categoryKey) - CATEGORY_ORDER.indexOf(b.categoryKey)) || byNameVi(a, b);

// Khoa được phép xem/ghi: tài khoản Khoa luôn là khoa của mình; Admin/Kỹ sư chọn khoa
function resolveDept(req, value, { allowAll = false } = {}) {
    if (req.user.role === 'user') return { dept: req.user.departmentKey };
    if (req.user.role !== 'admin' && req.user.role !== 'technician') return { error: 'Không có quyền truy cập.', status: 403 };
    if (allowAll && (!value || value === 'all')) return { dept: 'all' };
    if (!value || !departments[value]) return { error: 'Vui lòng chọn khoa/phòng hợp lệ.', status: 400 };
    return { dept: value };
}

// -----------------------------------------------------------------
// Giờ sử dụng của TẤT CẢ thiết bị trong khoa cho MỘT ngày (dùng cho màn hình ghi theo nhóm)
// GET /api/usage/day?dept=icu&date=2026-11-19
// -----------------------------------------------------------------
router.get('/api/usage/day', authenticateToken, async (req, res) => {
    try {
        const r = resolveDept(req, req.query.dept);
        if (r.error) return res.status(r.status).json({ message: r.error });
        const today = todayVN();
        const date = req.query.date || today;
        if (!isValidDateStr(date) || date > today) return res.status(400).json({ message: 'Ngày không hợp lệ.' });

        const list = await Equipment.find({ department: r.dept }).select('name serial status category department usageHistory').lean();
        const items = list.map(eq => {
            const h = (eq.usageHistory || []).find(x => x.date === date);
            return {
                _id: eq._id, name: eq.name, serial: eq.serial, status: eq.status,
                categoryKey: effectiveCategory(eq),
                locked: req.user.role === 'user' && isLocked(eq),
                beforeCreation: date < createdDateOf(eq),
                hours: h ? h.hours : null,
                backfilled: !!(h && h.backfilled),
                estimated: !!(h && h.estimated),
                loggedBy: h && h.loggedBy ? h.loggedBy : null
            };
        }).sort(byCategoryThenName);

        res.json({ date, today, goLive: cfg.GO_LIVE_DATE, dept: r.dept, items });
    } catch (error) {
        console.error('Lỗi khi lấy giờ sử dụng theo ngày:', error);
        res.status(500).json({ message: 'Lỗi server khi lấy giờ sử dụng.' });
    }
});

// -----------------------------------------------------------------
// GHI GIỜ SỬ DỤNG THEO NHÓM THIẾT BỊ (có ngoại trừ / giờ riêng từng máy)
// POST /api/usage/group-fill
// Body: { dept, from, to, mode, overwrite, dryRun,
//         entries: [{ equipmentId, hours, overwrite? }] }
//  - Thiết bị bị "ngoại trừ" thì giao diện không gửi lên.
//  - Thiết bị có "giờ riêng" gửi hours riêng và overwrite=true (ghi đè cả ngày đã có số liệu).
// -----------------------------------------------------------------
router.post('/api/usage/group-fill', authenticateToken, async (req, res) => {
    try {
        if (req.user.role !== 'user' && req.user.role !== 'admin') {
            return res.status(403).json({ message: 'Tài khoản này không được ghi giờ sử dụng.' });
        }
        const { dept: deptInput, from, to, mode = 'all', overwrite = false, dryRun = false, entries } = req.body;
        const r = resolveDept(req, deptInput);
        if (r.error) return res.status(r.status).json({ message: r.error });

        if (!Array.isArray(entries) || entries.length === 0) {
            return res.status(400).json({ message: 'Chưa chọn thiết bị nào để ghi.' });
        }
        if (entries.length > 3000) return res.status(400).json({ message: 'Quá nhiều thiết bị trong một lần ghi.' });
        const range = resolveDates({ from, to, mode }, req.user.role);
        if (range.error) return res.status(400).json({ message: range.error });

        // Kiểm tra số giờ từng thiết bị
        const wanted = new Map();
        for (const e of entries) {
            const id = String(e && e.equipmentId || '');
            const value = parseHours(e && e.hours);
            if (!isObjectId(id)) return res.status(400).json({ message: 'Danh sách thiết bị không hợp lệ.' });
            if (value === null) return res.status(400).json({ message: 'Số giờ sử dụng phải là số từ 0 đến 24.' });
            wanted.set(id, { value, overwrite: !!e.overwrite });
        }

        const docs = await Equipment.find({ _id: { $in: [...wanted.keys()] } });
        if (docs.length !== wanted.size) return res.status(404).json({ message: 'Có thiết bị không tồn tại (có thể đã bị xóa). Vui lòng tải lại trang.' });
        if (docs.some(eq => eq.department !== r.dept)) {
            return res.status(403).json({ message: 'Chỉ được ghi cho thiết bị thuộc khoa đang chọn.' });
        }

        const summary = { ...newSummary(), lockedSkipped: 0 };
        for (const eq of docs) {
            if (req.user.role === 'user' && isLocked(eq)) { summary.lockedSkipped++; continue; }
            const w = wanted.get(eq._id.toString());
            summary.devices++;
            const changed = fillDevice(eq, range.dates, w.value,
                { overwrite: overwrite || w.overwrite, dryRun, username: req.user.username }, summary);
            if (changed) await eq.save();
        }

        const written = summary.newDays + summary.overwrittenDays + summary.replacedEstimates;
        const days = range.dates.length;
        const when = from === to ? `ngày ${fmtVN(from)}` : `${days} ngày (${fmtVN(from)} – ${fmtVN(to)})`;
        res.json({
            ...summary,
            dryRun: !!dryRun,
            daysWritten: written,
            message: dryRun
                ? `Sẽ ghi ${written} lượt cho ${summary.devices} thiết bị, ${when}.`
                : (written > 0 ? `Đã ghi giờ sử dụng cho ${summary.devices} thiết bị, ${when}.` : 'Không có ô nào cần ghi (các ngày đã có số liệu).')
        });
    } catch (error) {
        console.error('Lỗi khi ghi giờ sử dụng theo nhóm:', error);
        res.status(500).json({ message: 'Lỗi server khi ghi giờ sử dụng theo nhóm.' });
    }
});

// -----------------------------------------------------------------
// BÁO CÁO XEM LẠI GIỜ SỬ DỤNG theo ngày / tuần / tháng, khoảng thời gian tùy ý
// GET /api/usage/report?dept=icu|all&category=monitor&equipmentId=...&from=...&to=...&groupBy=day|week|month
// -----------------------------------------------------------------
const MONTH_LABEL = (key) => `T${Number(key.slice(5, 7))}/${key.slice(0, 4)}`;

function buildPeriods(from, to, groupBy) {
    const periods = [];
    const seen = new Map();
    for (let d = from; d <= to; d = addDays(d, 1)) {
        let key, label;
        if (groupBy === 'week') { key = weekStartOf(d); label = weekLabel(key); }
        else if (groupBy === 'month') { key = d.slice(0, 7); label = MONTH_LABEL(key); }
        else { key = d; label = `${d.slice(8, 10)}/${d.slice(5, 7)}`; }
        if (!seen.has(key)) { const p = { key, label, start: d, end: d, days: 0 }; seen.set(key, p); periods.push(p); }
        const p = seen.get(key); p.end = d; p.days++;
    }
    return { periods, keyOf: (d) => groupBy === 'week' ? weekStartOf(d) : (groupBy === 'month' ? d.slice(0, 7) : d) };
}

const round1 = (n) => Math.round(n * 10) / 10;

router.get('/api/usage/report', authenticateToken, async (req, res) => {
    try {
        const r = resolveDept(req, req.query.dept, { allowAll: true });
        if (r.error) return res.status(r.status).json({ message: r.error });
        const groupBy = ['day', 'week', 'month'].includes(req.query.groupBy) ? req.query.groupBy : 'day';
        const today = todayVN();
        let { from, to } = req.query;
        if (!isValidDateStr(from) || !isValidDateStr(to)) return res.status(400).json({ message: 'Vui lòng chọn khoảng thời gian hợp lệ.' });
        if (from > to) return res.status(400).json({ message: 'Ngày bắt đầu phải trước hoặc bằng ngày kết thúc.' });
        if (from > today) return res.status(400).json({ message: 'Khoảng thời gian chưa đến.' });
        if (to > today) to = today; // không tính ngày chưa đến
        if (diffDays(from, to) > 800) return res.status(400).json({ message: 'Khoảng thời gian quá dài (tối đa khoảng 2 năm).' });

        const query = r.dept === 'all' ? {} : { department: r.dept };
        if (req.query.equipmentId && req.query.equipmentId !== 'all') {
            if (!isObjectId(req.query.equipmentId)) return res.status(400).json({ message: 'Thiết bị không hợp lệ.' });
            query._id = req.query.equipmentId;
        }
        let list = await Equipment.find(query).select('name serial status category department usageHistory').lean();
        list = list.map(eq => ({ ...eq, categoryKey: effectiveCategory(eq) }));
        if (req.query.category && req.query.category !== 'all') list = list.filter(eq => eq.categoryKey === req.query.category);

        const { periods, keyOf } = buildPeriods(from, to, groupBy);
        if (r.dept === 'all' && groupBy === 'day' && periods.length > 62) {
            return res.status(400).json({ message: 'Xem toàn viện theo từng ngày chỉ hỗ trợ tối đa 62 ngày. Hãy chọn "Gom theo tuần" hoặc "tháng".' });
        }

        const periodTotals = Object.fromEntries(periods.map(p => [p.key, { hours: 0, devices: 0 }]));
        const devices = list.map(eq => {
            const created = createdDateOf(eq);
            const startExpected = [from, created, cfg.GO_LIVE_DATE].sort().pop();
            const expectedDays = startExpected > to ? 0 : diffDays(startExpected, to) + 1;
            const series = {};
            let total = 0, loggedDays = 0, maxDay = 0, estimatedTotal = 0, estimatedDays = 0;
            for (const h of eq.usageHistory || []) {
                if (!h || h.date < from || h.date > to) continue;
                const hours = Number(h.hours) || 0;
                const k = keyOf(h.date);
                series[k] = round1((series[k] || 0) + hours);
                total += hours; loggedDays++;
                if (h.estimated) { estimatedTotal += hours; estimatedDays++; }
                if (hours > maxDay) maxDay = hours;
            }
            Object.keys(series).forEach(k => { periodTotals[k].hours += series[k]; periodTotals[k].devices++; });
            const avg = loggedDays ? total / loggedDays : 0;
            return {
                _id: eq._id, name: eq.name, serial: eq.serial, department: eq.department,
                departmentName: departments[eq.department] || eq.department,
                status: eq.status, categoryKey: eq.categoryKey,
                total: round1(total), loggedDays, expectedDays,
                estimatedTotal: round1(estimatedTotal), estimatedDays,
                missingDays: Math.max(expectedDays - loggedDays, 0),
                coveragePercent: expectedDays ? Math.min(100, Math.round(loggedDays / expectedDays * 100)) : (loggedDays ? 100 : 0),
                avgPerLoggedDay: round1(avg),
                efficiencyPercent: round1(avg / cfg.RATED_HOURS_PER_DAY * 100),
                maxDay,
                series
            };
        }).sort(byCategoryThenName);

        // Tổng hợp theo nhóm thiết bị
        const catMap = new Map();
        for (const d of devices) {
            if (!catMap.has(d.categoryKey)) catMap.set(d.categoryKey, { key: d.categoryKey, label: (CATEGORY_MAP[d.categoryKey] || CATEGORY_MAP[OTHER]).label, devices: 0, total: 0, loggedDays: 0, expectedDays: 0 });
            const c = catMap.get(d.categoryKey);
            c.devices++; c.total += d.total; c.loggedDays += d.loggedDays; c.expectedDays += d.expectedDays;
        }
        const categories = [...catMap.values()].map(c => ({
            ...c, total: round1(c.total),
            avgPerLoggedDay: c.loggedDays ? round1(c.total / c.loggedDays) : 0,
            coveragePercent: c.expectedDays ? Math.min(100, Math.round(c.loggedDays / c.expectedDays * 100)) : 0
        })).sort((a, b) => CATEGORY_ORDER.indexOf(a.key) - CATEGORY_ORDER.indexOf(b.key));

        const totalHours = devices.reduce((s, d) => s + d.total, 0);
        const loggedDeviceDays = devices.reduce((s, d) => s + d.loggedDays, 0);
        const expectedDeviceDays = devices.reduce((s, d) => s + d.expectedDays, 0);

        res.json({
            dept: r.dept, from, to, groupBy, today,
            ratedHoursPerDay: cfg.RATED_HOURS_PER_DAY,
            periods: periods.map(p => ({ ...p, hours: round1(periodTotals[p.key].hours), devicesLogged: periodTotals[p.key].devices })),
            summary: {
                devices: devices.length,
                totalHours: round1(totalHours),
                estimatedHours: round1(devices.reduce((s, d) => s + d.estimatedTotal, 0)),
                loggedDeviceDays, expectedDeviceDays,
                coveragePercent: expectedDeviceDays ? Math.min(100, Math.round(loggedDeviceDays / expectedDeviceDays * 100)) : 0,
                avgPerLoggedDay: loggedDeviceDays ? round1(totalHours / loggedDeviceDays) : 0
            },
            categories,
            devices
        });
    } catch (error) {
        console.error('Lỗi khi lập báo cáo giờ sử dụng:', error);
        res.status(500).json({ message: 'Lỗi server khi lập báo cáo giờ sử dụng.' });
    }
});

// -----------------------------------------------------------------
// DỮ LIỆU BÁO CÁO CHI TIẾT MỘT NHÓM THIẾT BỊ (mặc định: máy thở) — để xuất Excel nộp lãnh đạo
// GET /api/usage/category-report?category=may_tho&dept=all|icu&from=...&to=...
// Trả về từng máy kèm số giờ TỪNG NGÀY (tách số liệu thực tế / ước tính)
// -----------------------------------------------------------------
router.get('/api/usage/category-report', authenticateToken, async (req, res) => {
    try {
        const r = resolveDept(req, req.query.dept, { allowAll: true });
        if (r.error) return res.status(r.status).json({ message: r.error });
        const category = req.query.category && CATEGORY_MAP[req.query.category] ? req.query.category : 'may_tho';
        const today = todayVN();
        let { from, to } = req.query;
        if (!isValidDateStr(from) || !isValidDateStr(to)) return res.status(400).json({ message: 'Vui lòng chọn kỳ báo cáo hợp lệ.' });
        if (from > to) return res.status(400).json({ message: 'Ngày bắt đầu phải trước hoặc bằng ngày kết thúc.' });
        if (from > today) return res.status(400).json({ message: 'Kỳ báo cáo chưa đến.' });
        if (to > today) to = today;
        if (diffDays(from, to) > 800) return res.status(400).json({ message: 'Kỳ báo cáo quá dài (tối đa khoảng 2 năm).' });

        const query = r.dept === 'all' ? {} : { department: r.dept };
        const list = await Equipment.find(query)
            .select('name serial status category subtype department manufacturer year description inspection usageHistory').lean();
        const devices = list.filter(eq => effectiveCategory(eq) === category).map(eq => ({
            _id: eq._id, name: eq.name, serial: eq.serial, status: eq.status,
            department: eq.department, departmentName: departments[eq.department] || eq.department,
            manufacturer: eq.manufacturer || '', year: eq.year || '', subtype: eq.subtype || '',
            inspection: eq.inspection || null, description: eq.description || '',
            created: createdDateOf(eq),
            // [ngày, giờ, 1 = ước tính]
            entries: (eq.usageHistory || []).filter(h => h && h.date >= from && h.date <= to)
                .map(h => [h.date, Number(h.hours) || 0, h.estimated ? 1 : 0])
                .sort((a, b) => a[0].localeCompare(b[0]))
        })).sort((a, b) => a.departmentName.localeCompare(b.departmentName, 'vi') || byNameVi(a, b));

        res.json({
            from, to, today, goLive: cfg.GO_LIVE_DATE,
            scope: r.dept, scopeName: r.dept === 'all' ? 'Toàn viện' : (departments[r.dept] || r.dept),
            category: { key: category, label: CATEGORY_MAP[category].label },
            ratedHoursPerDay: cfg.RATED_HOURS_PER_DAY,
            generatedBy: req.user.username,
            model: category === 'may_tho' ? describeModel() : null,
            devices
        });
    } catch (error) {
        console.error('Lỗi khi lấy dữ liệu báo cáo nhóm thiết bị:', error);
        res.status(500).json({ message: 'Lỗi server khi lập báo cáo.' });
    }
});

module.exports = router;

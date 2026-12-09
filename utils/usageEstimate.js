// Sinh số giờ sử dụng ƯỚC TÍNH cho máy thở theo mô hình ở config/ventilatorModel.js
const MODEL = require('../config/ventilatorModel');
const { addDays } = require('./dateVN');

// --- Số ngẫu nhiên có "hạt giống" (cùng serial -> cùng kết quả) ---
function hashString(str) {
    let h = 2166136261 >>> 0;
    for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
    return h >>> 0;
}
function mulberry32(seed) {
    let a = seed >>> 0;
    return function () {
        a = (a + 0x6D2B79F5) >>> 0;
        let t = a;
        t = Math.imul(t ^ (t >>> 15), t | 1);
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}
const randInt = (rnd, [a, b]) => a + Math.floor(rnd() * (b - a + 1));
// Phân bố tam giác [min, max, mode]
function triangular(rnd, [min, max, mode]) {
    const u = rnd(), c = (mode - min) / (max - min);
    return u < c ? min + Math.sqrt(u * (max - min) * (mode - min)) : max - Math.sqrt((1 - u) * (max - min) * (max - mode));
}
const roundStep = (v, step) => Math.round(v / step) * step;

const HOLIDAYS = new Set(MODEL.holidays);
const isOffday = (d) => { const w = new Date(d + 'T00:00:00Z').getUTCDay(); return w === 0 || w === 6 || HOLIDAYS.has(d); };

function profileFor(department) {
    return MODEL.profiles.find(p => Array.isArray(p.departments) && p.departments.includes(department))
        || MODEL.profiles.find(p => p.departments === '*');
}
function paramsFor(department, subtype) {
    const p = profileFor(department);
    return { profile: p, params: subtype === 'lowflow' ? p.lowflow : p.invasive };
}

// Trả về Map(date -> hours) cho mọi ngày trong [from, to] (0 = ngày không dùng).
// Luôn mô phỏng từ ngày `start` (ngày bắt đầu áp dụng) để kết quả không phụ thuộc khoảng điền.
function estimateSeries({ serial, department, subtype, start, from, to }) {
    const { params } = paramsFor(department, subtype);
    const rnd = mulberry32(hashString(`${MODEL.version}|${serial}`));
    const out = new Map();
    // Giờ của từng ngày dùng hạt giống riêng (serial + ngày) -> không phụ thuộc khoảng ngày được điền
    const hoursOf = (d) => roundStep(triangular(mulberry32(hashString(`${MODEL.version}|${serial}|${d}`)), params.hours), MODEL.hoursStep);
    const used = new Set();

    if (params.mode === 'daily') {
        for (let d = start; d <= to; d = addDays(d, 1)) {
            const p = isOffday(d) ? params.pOffday : params.pWorkday;
            if (rnd() < p) used.add(d);
        }
    } else if (params.mode === 'episodes') {
        let d = addDays(start, randInt(rnd, [0, params.gapDays[1]])); // lệch pha giữa các máy
        while (d <= to) {
            const len = randInt(rnd, params.episodeDays);
            for (let i = 0; i < len; i++) used.add(addDays(d, i));
            d = addDays(d, len + randInt(rnd, params.gapDays));
        }
    } else if (params.mode === 'monthlyDays') {
        for (let m = start.slice(0, 7) + '-01'; m <= to; ) {
            const [y, mo] = m.split('-').map(Number);
            const daysInMonth = new Date(Date.UTC(y, mo, 0)).getUTCDate();
            const target = randInt(rnd, params.daysPerMonth);
            const taken = new Set();
            let count = 0, guard = 0;
            while (count < target && guard++ < 200) {
                const len = Math.min(randInt(rnd, params.episodeDays), target - count);
                const s = randInt(rnd, [1, daysInMonth - len + 1]);
                let ok = true;
                for (let i = -1; i <= len; i++) if (taken.has(s + i)) { ok = false; break; } // cách nhau ít nhất 1 ngày
                if (!ok) continue;
                for (let i = 0; i < len; i++) { taken.add(s + i); count++; }
            }
            taken.forEach(day => used.add(`${m.slice(0, 7)}-${String(day).padStart(2, '0')}`));
            m = mo === 12 ? `${y + 1}-01-01` : `${y}-${String(mo + 1).padStart(2, '0')}-01`;
        }
    }
    for (let d = from < start ? start : from; d <= to; d = addDays(d, 1)) {
        out.set(d, used.has(d) ? hoursOf(d) : 0);
    }
    return out;
}

// Mô tả mô hình (để đưa vào báo cáo Excel, phần "Phương pháp")
function describeModel() {
    const modeText = (p) => {
        const h = `${p.hours[0]}–${p.hours[1]} giờ/ngày (hay gặp ${p.hours[2]} giờ)`;
        if (p.mode === 'daily') return `Mỗi ngày máy được dùng với xác suất ${Math.round(p.pWorkday * 100)}% (ngày làm việc) / ${Math.round(p.pOffday * 100)}% (ngày nghỉ, lễ); ${h}`;
        if (p.mode === 'episodes') return `Mỗi người bệnh thở ${p.episodeDays[0]}–${p.episodeDays[1]} ngày liên tiếp, máy nghỉ ${p.gapDays[0]}–${p.gapDays[1]} ngày giữa 2 ca; ${h}`;
        return `Mỗi tháng máy dùng ${p.daysPerMonth[0]}–${p.daysPerMonth[1]} ngày, chia đợt ${p.episodeDays[0]}–${p.episodeDays[1]} ngày; ${h}`;
    };
    const expectedDays = (p) => {
        if (p.mode === 'daily') return 30.4 * (5 / 7 * p.pWorkday + 2 / 7 * p.pOffday);
        if (p.mode === 'episodes') { const e = (p.episodeDays[0] + p.episodeDays[1]) / 2, g = (p.gapDays[0] + p.gapDays[1]) / 2; return 30.4 * e / (e + g); }
        return (p.daysPerMonth[0] + p.daysPerMonth[1]) / 2;
    };
    return {
        version: MODEL.version,
        subtypes: MODEL.subtypes,
        sources: MODEL.sources,
        profiles: MODEL.profiles.map(p => ({
            key: p.key, label: p.label, basis: p.basis,
            rows: ['invasive', 'lowflow'].map(t => {
                const prm = p[t], days = expectedDays(prm);
                return { subtype: t, rule: modeText(prm), expectedDaysPerMonth: Math.round(days * 10) / 10, expectedHoursPerMonth: Math.round(days * prm.hours[2]) };
            })
        }))
    };
}

module.exports = { estimateSeries, profileFor, paramsFor, describeModel, MODEL };

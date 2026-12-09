/* =====================================================================
   BÁO CÁO EXCEL SỬ DỤNG NHÓM THIẾT BỊ (mặc định: MÁY THỞ) — để nộp lãnh đạo
   Đầu vào: dữ liệu từ GET /api/usage/category-report. Đầu ra: MiniXlsx.Workbook gồm
     1. Tổng quan          — chỉ số chính, tổng hợp theo khoa / tháng / loại máy, 4 biểu đồ, chữ ký
     2. Theo khoa          — bảng chi tiết từng khoa + biểu đồ
     3. Theo tháng         — giờ sử dụng và hiệu suất tháng × khoa (tô màu nhiệt)
     4. Theo máy           — từng máy: giờ, ngày dùng, hiệu suất, kiểm định (có bộ lọc)
     5. Máy x Tháng        — giờ sử dụng từng máy theo tháng
     6. Nhật ký theo ngày  — số giờ từng ngày của từng máy (ô tím nghiêng = số ước tính)
     7. Phương pháp        — định nghĩa chỉ số, mô hình ước tính, nguồn tham khảo
   ===================================================================== */
(function (root, factory) {
    const api = factory();
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    else root.UsageReportXlsx = api;
})(typeof self !== 'undefined' ? self : this, function () {
    'use strict';

    const DAY = 86400000;
    const toUTC = (s) => { const [y, m, d] = s.split('-').map(Number); return Date.UTC(y, m - 1, d); };
    const addDays = (s, n) => new Date(toUTC(s) + n * DAY).toISOString().slice(0, 10);
    const diffDays = (a, b) => Math.round((toUTC(b) - toUTC(a)) / DAY);
    const vn = (s) => s ? s.split('-').reverse().join('/') : '';
    const monthLabel = (k) => `Tháng ${Number(k.slice(5, 7))}/${k.slice(0, 4)}`;
    const r1 = (n) => Math.round(n * 10) / 10;
    const SUBTYPE = { invasive: 'Xâm nhập', lowflow: 'Không xâm nhập / dòng thấp' };
    const STATUS = { active: 'Hoạt động', maintenance: 'Bảo trì', inactive: 'Ngừng hoạt động' };
    const guessSubtype = (d) => d.subtype === 'invasive' || d.subtype === 'lowflow' ? d.subtype
        : (/bipap|cpap|hfnc|airvo|high ?flow|dòng thấp|không xâm nhập/i.test(d.name || '') ? 'lowflow' : 'invasive');
    function classify(u) {
        if (u >= 0.4) return 'Cao';
        if (u >= 0.2) return 'Trung bình';
        if (u >= 0.05) return 'Thấp';
        return 'Rất thấp';
    }
    function inspectionStatus(ins, today) {
        if (!ins || !ins.expiry) return 'Chưa có thông tin';
        if (ins.expiry < today) return 'Quá hạn';
        if (diffDays(today, ins.expiry) <= 60) return 'Sắp hết hạn (≤ 60 ngày)';
        return 'Còn hạn';
    }

    // ----------------------------------------------------------------- TÍNH TOÁN
    function compute(data) {
        const { from, to } = data;
        const months = [];
        for (let d = from; d <= to; d = addDays(d, 1)) { const k = d.slice(0, 7); if (!months.includes(k)) months.push(k); }
        const periodDays = diffDays(from, to) + 1;
        const devices = data.devices.map(d => {
            const start = [from, d.created || from].sort().pop();
            const serviceDays = start > to ? 0 : diffDays(start, to) + 1;
            const m = { total: 0, actual: 0, est: 0, recorded: 0, used: 0, serviceDays, start, byMonth: {}, svcMonth: {}, daily: new Map() };
            months.forEach(k => {
                const first = k + '-01' < start ? start : k + '-01';
                const [y, mo] = k.split('-').map(Number);
                const lastOfMonth = `${k}-${String(new Date(Date.UTC(y, mo, 0)).getUTCDate()).padStart(2, '0')}`;
                const last = lastOfMonth > to ? to : lastOfMonth;
                m.svcMonth[k] = first > last ? 0 : diffDays(first, last) + 1;
                m.byMonth[k] = { total: 0, actual: 0, est: 0, used: 0 };
            });
            for (const [date, hours, est] of d.entries) {
                const h = Number(hours) || 0;
                m.total += h; m.recorded++;
                if (est) m.est += h; else m.actual += h;
                if (h > 0) m.used++;
                const bm = m.byMonth[date.slice(0, 7)];
                if (bm) { bm.total += h; if (est) bm.est += h; else bm.actual += h; if (h > 0) bm.used++; }
                m.daily.set(date, [h, est]);
            }
            m.util = serviceDays ? m.total / (serviceDays * 24) : 0;
            m.usedRate = serviceDays ? m.used / serviceDays : 0;
            m.avgUsed = m.used ? m.total / m.used : 0;
            m.perMonth = serviceDays ? m.total / serviceDays * 30.4 : 0;
            m.missing = Math.max(serviceDays - m.recorded, 0);
            return { ...d, subtype: guessSubtype(d), m };
        });
        const agg = (list) => {
            const a = { n: list.length, invasive: 0, lowflow: 0, total: 0, actual: 0, est: 0, used: 0, recorded: 0, svc: 0 };
            list.forEach(d => { a[d.subtype]++; a.total += d.m.total; a.actual += d.m.actual; a.est += d.m.est; a.used += d.m.used; a.recorded += d.m.recorded; a.svc += d.m.serviceDays; });
            a.util = a.svc ? a.total / (a.svc * 24) : 0;
            a.usedRate = a.svc ? a.used / a.svc : 0;
            a.avgUsed = a.used ? a.total / a.used : 0;
            a.perDevMonth = a.svc ? a.total / a.svc * 30.4 : 0;
            a.missing = Math.max(a.svc - a.recorded, 0);
            return a;
        };
        const deptKeys = [...new Set(devices.map(d => d.department))];
        const depts = deptKeys.map(k => ({ key: k, name: devices.find(d => d.department === k).departmentName, devices: devices.filter(d => d.department === k) }))
            .map(x => ({ ...x, a: agg(x.devices) }))
            .sort((p, q) => q.a.total - p.a.total);
        const monthAgg = months.map(k => {
            let total = 0, actual = 0, est = 0, svc = 0, active = 0;
            devices.forEach(d => { const b = d.m.byMonth[k]; total += b.total; actual += b.actual; est += b.est; svc += d.m.svcMonth[k]; if (d.m.svcMonth[k]) active++; });
            return { key: k, total, actual, est, svc, devices: active, util: svc ? total / (svc * 24) : 0, perDev: active ? total / active : 0 };
        });
        const types = ['invasive', 'lowflow'].map(t => ({ key: t, label: SUBTYPE[t], a: agg(devices.filter(d => d.subtype === t)) })).filter(t => t.a.n);
        return { devices, depts, months, monthAgg, types, all: agg(devices), periodDays };
    }

    // ----------------------------------------------------------------- DỰNG FILE
    function build(data, MiniXlsx) {
        const C = compute(data);
        const label = data.category.label;
        const LABEL = label.toUpperCase();
        const today = data.today;
        const wb = new MiniXlsx.Workbook({ title: `Báo cáo sử dụng ${label}`, author: data.generatedBy || '', footer: `Báo cáo sử dụng ${label} — ${data.scopeName} — ${vn(data.from)}–${vn(data.to)}` });

        // ---- Bộ kiểu ----
        const NAVY = '1E3A8A', BLUE = '2563EB', PURPLE = 'A78BFA', TEAL = '0F766E';
        const S = {
            title: { font: { bold: true, size: 16, color: NAVY }, align: { h: 'center', v: 'center' } },
            subtitle: { font: { size: 11, color: '334155' }, align: { h: 'center', v: 'center', wrap: true } },
            note: { font: { italic: true, size: 10, color: '5B6472' }, align: { v: 'top', wrap: true } },
            warn: { font: { italic: true, size: 10, color: '7C3AED' }, fill: 'F5F3FF', border: { all: 'thin', color: 'DDD6FE' }, align: { v: 'center', wrap: true } },
            section: { font: { bold: true, size: 12, color: NAVY }, fill: 'DBEAFE', align: { v: 'center' } },
            th: { font: { bold: true, color: 'FFFFFF', size: 10.5 }, fill: NAVY, border: { all: 'thin', color: '94A3B8' }, align: { h: 'center', v: 'center', wrap: true } },
            td: { border: true, align: { v: 'center', wrap: true } },
            tdC: { border: true, align: { h: 'center', v: 'center' } },
            int: { border: true, numFmt: '#,##0', align: { v: 'center' } },
            num: { border: true, numFmt: '#,##0.0', align: { v: 'center' } },
            pct: { border: true, numFmt: '0.0%', align: { v: 'center' } },
            totL: { font: { bold: true }, fill: 'F1F5F9', border: true, align: { v: 'center' } },
            totI: { font: { bold: true }, fill: 'F1F5F9', border: true, numFmt: '#,##0', align: { v: 'center' } },
            totN: { font: { bold: true }, fill: 'F1F5F9', border: true, numFmt: '#,##0.0', align: { v: 'center' } },
            totP: { font: { bold: true }, fill: 'F1F5F9', border: true, numFmt: '0.0%', align: { v: 'center' } },
            kpiL: { border: true, align: { h: 'left', v: 'center', wrap: true, indent: 1 } },
            kpiV: { font: { bold: true, color: NAVY }, border: true, numFmt: '#,##0.0', align: { h: 'right', v: 'center' } },
            kpiVI: { font: { bold: true, color: NAVY }, border: true, numFmt: '#,##0', align: { h: 'right', v: 'center' } },
            kpiVP: { font: { bold: true, color: NAVY }, border: true, numFmt: '0.0%', align: { h: 'right', v: 'center' } },
            kpiVT: { font: { bold: true, color: NAVY }, border: true, align: { h: 'right', v: 'center', wrap: true } },
            kpiN: { font: { size: 10, color: '5B6472' }, border: true, align: { v: 'center', wrap: true } },
            bad: { font: { bold: true, color: 'B91C1C' }, border: true, align: { h: 'center', v: 'center' } },
            sign: { font: { bold: true }, align: { h: 'center' } },
            signN: { font: { italic: true, size: 10 }, align: { h: 'center' } },
            dayH: { font: { bold: true, size: 9, color: 'FFFFFF' }, fill: NAVY, border: { all: 'thin', color: '94A3B8' }, align: { h: 'center', v: 'center' } },
            dayV: { font: { size: 9 }, border: { all: 'thin', color: 'E2E8F0' }, numFmt: '0.#', align: { h: 'center' } },
            dayZ: { font: { size: 9, color: 'B0B8C4' }, border: { all: 'thin', color: 'E2E8F0' }, numFmt: '0', align: { h: 'center' } },
            dayE: { font: { size: 9, italic: true, color: '6D28D9' }, fill: 'F3E8FF', border: { all: 'thin', color: 'E2E8F0' }, numFmt: '0.#', align: { h: 'center' } },
            dayEZ: { font: { size: 9, italic: true, color: 'C4B5FD' }, fill: 'FAF5FF', border: { all: 'thin', color: 'E2E8F0' }, numFmt: '0', align: { h: 'center' } },
            dayN: { fill: 'FEF2F2', border: { all: 'thin', color: 'E2E8F0' } }
        };
        const cls = (u) => classify(u);
        const estShare = C.all.total ? C.all.est / C.all.total : 0;
        const periodText = `${vn(data.from)} – ${vn(data.to)} (${C.periodDays} ngày)`;

        // ================================================================ 1. TỔNG QUAN
        const s1 = wb.addSheet('Tổng quan', { gridLines: false, tabColor: NAVY });
        s1.widths([40, 13, 13, 13, 13, 13, 14, 3, 10, 10, 10, 10, 10, 10, 10, 10, 10]);
        s1.merge(0, 0, 0, 16, `BÁO CÁO TÌNH HÌNH SỬ DỤNG ${LABEL}`, S.title).height(0, 30);
        s1.merge(1, 0, 1, 16, `Phạm vi: ${data.scopeName}   |   Kỳ báo cáo: ${periodText}   |   Ngày lập: ${vn(today)}`, S.subtitle).height(1, 20);
        s1.merge(2, 0, 2, 16, `Số liệu lấy từ Hệ thống Quản lý Thiết bị Y tế. Tổng giờ gồm giờ Khoa ghi nhận thực tế và giờ ƯỚC TÍNH theo mô hình cho những ngày Khoa chưa ghi (hiện chiếm ${(estShare * 100).toFixed(1)}% tổng giờ). Cách tính xem sheet "Phương pháp".`, estShare > 0 ? S.warn : S.note).height(2, 34);

        let r = 4;
        s1.merge(r, 0, r, 6, 'I. CHỈ SỐ CHÍNH', S.section).height(r, 20); r++;
        const best = C.devices.filter(d => d.m.serviceDays).sort((a, b) => b.m.util - a.m.util);
        const ins = C.devices.map(d => inspectionStatus(d.inspection, today));
        const kpis = [
            [`Số ${label.toLowerCase()} trong báo cáo`, C.all.n, S.kpiVI, `máy, thuộc ${C.depts.length} khoa/phòng`],
            ['   – Máy thở xâm nhập', C.all.invasive, S.kpiVI, 'máy'],
            ['   – Máy thở không xâm nhập / dòng thấp (BiPAP, HFNC)', C.all.lowflow, S.kpiVI, 'máy'],
            ['Tổng số giờ sử dụng', C.all.total, S.kpiV, 'giờ'],
            ['   – Khoa ghi nhận thực tế', C.all.actual, S.kpiV, `giờ (${C.all.total ? (C.all.actual / C.all.total * 100).toFixed(1) : 0}%)`],
            ['   – Ước tính theo mô hình', C.all.est, S.kpiV, `giờ (${(estShare * 100).toFixed(1)}%)`],
            ['Hiệu suất sử dụng chung', C.all.util, S.kpiVP, '= Tổng giờ ÷ (Số ngày-máy theo dõi × 24 giờ)'],
            ['Số giờ sử dụng trung bình / máy / tháng', C.all.perDevMonth, S.kpiV, 'giờ'],
            ['Số ngày có sử dụng trung bình / máy / tháng', C.all.svc ? C.all.used / C.all.svc * 30.4 : 0, S.kpiV, 'ngày'],
            ['Số giờ trung bình mỗi ngày có sử dụng', C.all.avgUsed, S.kpiV, 'giờ/ngày'],
            ['Máy có hiệu suất cao nhất', best[0] ? `${(best[0].m.util * 100).toFixed(1)}%` : '—', S.kpiVT, best[0] ? `${best[0].name} (${best[0].serial}) – ${best[0].departmentName}` : ''],
            ['Máy có hiệu suất thấp nhất', best.length ? `${(best[best.length - 1].m.util * 100).toFixed(1)}%` : '—', S.kpiVT, best.length ? `${best[best.length - 1].name} (${best[best.length - 1].serial}) – ${best[best.length - 1].departmentName}` : ''],
            ['Kiểm định: quá hạn / sắp hết hạn / chưa có thông tin', `${ins.filter(x => x === 'Quá hạn').length} / ${ins.filter(x => x.startsWith('Sắp')).length} / ${ins.filter(x => x.startsWith('Chưa')).length}`, S.kpiVT, `máy (tính đến ngày ${vn(today)})`]
        ];
        kpis.forEach(([l, v, st, n]) => {
            s1.set(r, 0, l, S.kpiL); s1.set(r, 1, v, st); s1.merge(r, 2, r, 6, n, S.kpiN); s1.height(r, (l.length > 40 || String(n).length > 60) ? 30 : 18); r++;
        });

        // II. THEO KHOA
        r++;
        s1.merge(r, 0, r, 6, 'II. TỔNG HỢP THEO KHOA', S.section).height(r, 20); r++;
        s1.row(r, ['Khoa / Phòng', 'Số máy', 'Tổng giờ', 'Thực tế (giờ)', 'Ước tính (giờ)', 'Hiệu suất', 'Xếp loại'], S.th).height(r, 32);
        const deptTop = r + 1;
        r++;
        C.depts.forEach(x => {
            s1.row(r, [x.name, x.a.n, r1(x.a.total), r1(x.a.actual), r1(x.a.est), x.a.util, cls(x.a.util)], [S.td, S.int, S.num, S.num, S.num, S.pct, S.tdC]); r++;
        });
        const deptBottom = r - 1;
        s1.row(r, ['Tổng cộng', C.all.n, r1(C.all.total), r1(C.all.actual), r1(C.all.est), C.all.util, cls(C.all.util)], [S.totL, S.totI, S.totN, S.totN, S.totN, S.totP, S.totL]); r++;

        // III. THEO THÁNG
        r++;
        s1.merge(r, 0, r, 6, 'III. TỔNG HỢP THEO THÁNG', S.section).height(r, 20); r++;
        s1.row(r, ['Tháng', 'Số máy', 'Tổng giờ', 'Thực tế (giờ)', 'Ước tính (giờ)', 'Hiệu suất', 'TB giờ / máy / tháng'], S.th).height(r, 32);
        const monTop = r + 1;
        r++;
        C.monthAgg.forEach(x => {
            s1.row(r, [monthLabel(x.key) + (x.key === data.to.slice(0, 7) && !data.to.endsWith(String(new Date(Date.UTC(+x.key.slice(0, 4), +x.key.slice(5, 7), 0)).getUTCDate())) ? ' (đến ' + vn(data.to).slice(0, 5) + ')' : ''), x.devices, r1(x.total), r1(x.actual), r1(x.est), x.util, r1(x.perDev)],
                [S.td, S.int, S.num, S.num, S.num, S.pct, S.num]); r++;
        });
        const monBottom = r - 1;
        s1.row(r, ['Cả kỳ', C.all.n, r1(C.all.total), r1(C.all.actual), r1(C.all.est), C.all.util, r1(C.all.perDevMonth)], [S.totL, S.totI, S.totN, S.totN, S.totN, S.totP, S.totN]); r++;

        // IV. THEO LOẠI MÁY
        r++;
        s1.merge(r, 0, r, 6, 'IV. THEO LOẠI MÁY', S.section).height(r, 20); r++;
        s1.row(r, ['Loại máy', 'Số máy', 'Tổng giờ', 'Thực tế (giờ)', 'Ước tính (giờ)', 'Hiệu suất', 'TB giờ/ngày dùng'], S.th).height(r, 32); r++;
        C.types.forEach(t => { s1.row(r, [t.label, t.a.n, r1(t.a.total), r1(t.a.actual), r1(t.a.est), t.a.util, r1(t.a.avgUsed)], [S.td, S.int, S.num, S.num, S.num, S.pct, S.num]); r++; });

        // Chữ ký
        r += 2;
        s1.merge(r, 0, r, 6, `……………, ngày ${today.slice(8, 10)} tháng ${today.slice(5, 7)} năm ${today.slice(0, 4)}`, { font: { italic: true }, align: { h: 'right' } }); r++;
        s1.set(r, 0, 'NGƯỜI LẬP BIỂU', S.sign); s1.merge(r, 3, r, 6, 'LÃNH ĐẠO ĐƠN VỊ', S.sign); r++;
        s1.set(r, 0, '(Ký, ghi rõ họ tên)', S.signN); s1.merge(r, 3, r, 6, '(Ký, ghi rõ họ tên)', S.signN);

        // Biểu đồ (bên phải)
        const nD = deptBottom - deptTop + 1;
        s1.chart({ type: 'bar', dir: 'bar', stacked: true, title: `Giờ sử dụng theo khoa (giờ)`, cats: [deptTop, 0, deptBottom, 0],
            series: [{ name: 'Khoa ghi nhận thực tế', ref: [deptTop, 3, deptBottom, 3], color: BLUE }, { name: 'Ước tính theo mô hình', ref: [deptTop, 4, deptBottom, 4], color: PURPLE }],
            from: { row: 4, col: 8 }, to: { row: 4 + Math.max(16, nD * 2 + 6), col: 17 }, gapWidth: 50 });
        const c2Top = 5 + Math.max(16, nD * 2 + 6);
        s1.chart({ type: 'bar', dir: 'bar', title: 'Hiệu suất sử dụng theo khoa (%)', cats: [deptTop, 0, deptBottom, 0], percent: true, numFmt: '0%',
            series: [{ name: 'Hiệu suất', ref: [deptTop, 5, deptBottom, 5], color: TEAL }], dataLabels: true,
            from: { row: c2Top, col: 8 }, to: { row: c2Top + Math.max(16, nD * 2 + 6), col: 17 }, gapWidth: 50 });
        const c3Top = c2Top + Math.max(16, nD * 2 + 6) + 1;
        s1.chart({ type: 'bar', dir: 'col', stacked: true, title: 'Giờ sử dụng theo tháng (giờ)', cats: [monTop, 0, monBottom, 0],
            series: [{ name: 'Khoa ghi nhận thực tế', ref: [monTop, 3, monBottom, 3], color: BLUE }, { name: 'Ước tính theo mô hình', ref: [monTop, 4, monBottom, 4], color: PURPLE }],
            from: { row: c3Top, col: 8 }, to: { row: c3Top + 18, col: 17 }, rotateLabels: C.months.length > 8 });
        s1.chart({ type: 'line', title: 'Hiệu suất sử dụng chung theo tháng (%)', cats: [monTop, 0, monBottom, 0], percent: true, numFmt: '0%',
            series: [{ name: 'Hiệu suất', ref: [monTop, 5, monBottom, 5], color: TEAL }], dataLabels: C.months.length <= 14,
            from: { row: c3Top + 19, col: 8 }, to: { row: c3Top + 37, col: 17 }, rotateLabels: C.months.length > 8 });

        // ================================================================ 2. THEO KHOA
        const s2 = wb.addSheet('Theo khoa', { freeze: { row: 4, col: 2 }, gridLines: false, tabColor: BLUE, printTitleRows: [3, 3] });
        s2.widths([6, 40, 9, 10, 12, 14, 14, 12, 13, 13, 13, 13, 13, 12, 13]);
        s2.merge(0, 0, 0, 14, `SỬ DỤNG ${LABEL} THEO KHOA`, S.title).height(0, 26);
        s2.merge(1, 0, 1, 14, `${data.scopeName} — Kỳ báo cáo ${periodText}`, S.subtitle);
        s2.row(3, ['STT', 'Khoa / Phòng', 'Số máy', 'Xâm nhập', 'Không xâm nhập / dòng thấp', 'Ngày-máy theo dõi', 'Ngày-máy có sử dụng', 'Tỷ lệ ngày có dùng', 'Tổng giờ', 'Thực tế (giờ)', 'Ước tính (giờ)', 'TB giờ / máy / tháng', 'TB giờ / ngày dùng', 'Hiệu suất', 'Xếp loại'], S.th).height(3, 45);
        let rr = 4;
        C.depts.forEach((x, i) => {
            s2.row(rr, [i + 1, x.name, x.a.n, x.a.invasive, x.a.lowflow, x.a.svc, x.a.used, x.a.usedRate, r1(x.a.total), r1(x.a.actual), r1(x.a.est), r1(x.a.perDevMonth), r1(x.a.avgUsed), x.a.util, cls(x.a.util)],
                [S.tdC, S.td, S.int, S.int, S.int, S.int, S.int, S.pct, S.num, S.num, S.num, S.num, S.num, S.pct, S.tdC]); rr++;
        });
        const d2b = rr - 1;
        s2.row(rr, ['', 'Tổng cộng', C.all.n, C.all.invasive, C.all.lowflow, C.all.svc, C.all.used, C.all.usedRate, r1(C.all.total), r1(C.all.actual), r1(C.all.est), r1(C.all.perDevMonth), r1(C.all.avgUsed), C.all.util, cls(C.all.util)],
            [S.totL, S.totL, S.totI, S.totI, S.totI, S.totI, S.totI, S.totP, S.totN, S.totN, S.totN, S.totN, S.totN, S.totP, S.totL]);
        s2.cond({ type: 'dataBar', range: [4, 13, d2b, 13], color: '5EA8A0' });
        s2.chart({ type: 'bar', dir: 'bar', title: 'Số giờ sử dụng trung bình / máy / tháng theo khoa', cats: [4, 1, d2b, 1],
            series: [{ name: 'Giờ / máy / tháng', ref: [4, 11, d2b, 11], color: BLUE }], dataLabels: true, numFmt: '#,##0',
            from: { row: rr + 2, col: 1 }, to: { row: rr + 4 + Math.max(14, C.depts.length * 2 + 4), col: 9 }, gapWidth: 50 });

        // ================================================================ 3. THEO THÁNG
        const s3 = wb.addSheet('Theo tháng', { freeze: { row: 4, col: 1 }, gridLines: false, tabColor: TEAL });
        const nd = C.depts.length;
        s3.widths([18].concat(C.depts.map(() => 14), [13, 12]));
        s3.merge(0, 0, 0, nd + 2, `GIỜ SỬ DỤNG ${LABEL} THEO THÁNG VÀ KHOA`, S.title).height(0, 26);
        s3.merge(1, 0, 1, nd + 2, `${data.scopeName} — Kỳ báo cáo ${periodText}. Màu càng đậm = dùng càng nhiều.`, S.subtitle);
        s3.merge(3, 0, 3, nd + 2, 'A. Tổng số giờ sử dụng (giờ)', S.section);
        s3.row(4, ['Tháng'].concat(C.depts.map(x => x.name), ['Tổng', 'Hiệu suất chung']), S.th).height(4, 48);
        let r3 = 5;
        C.monthAgg.forEach(mo => {
            const vals = C.depts.map(x => r1(x.devices.reduce((s, d) => s + d.m.byMonth[mo.key].total, 0)));
            s3.row(r3, [monthLabel(mo.key)].concat(vals, [r1(mo.total), mo.util]), [S.td].concat(C.depts.map(() => S.num), [S.totN, S.pct])); r3++;
        });
        s3.row(r3, ['Cả kỳ'].concat(C.depts.map(x => r1(x.a.total)), [r1(C.all.total), C.all.util]), [S.totL].concat(C.depts.map(() => S.totN), [S.totN, S.totP]));
        s3.cond({ type: 'colorScale', range: [5, 1, r3 - 1, nd], colors: ['FFFFFF', '93C5FD'] });
        r3 += 2;
        s3.merge(r3, 0, r3, nd + 2, 'B. Hiệu suất sử dụng (%) = giờ sử dụng ÷ (ngày-máy theo dõi × 24 giờ)', S.section); r3++;
        s3.row(r3, ['Tháng'].concat(C.depts.map(x => x.name), ['Chung']), S.th).height(r3, 48); r3++;
        const hs = r3;
        C.monthAgg.forEach(mo => {
            const vals = C.depts.map(x => {
                let t = 0, svc = 0; x.devices.forEach(d => { t += d.m.byMonth[mo.key].total; svc += d.m.svcMonth[mo.key]; });
                return svc ? t / (svc * 24) : 0;
            });
            s3.row(r3, [monthLabel(mo.key)].concat(vals, [mo.util]), [S.td].concat(C.depts.map(() => S.pct), [S.totP])); r3++;
        });
        s3.cond({ type: 'colorScale', range: [hs, 1, r3 - 1, nd], colors: ['FFFFFF', '5EEAD4'] });

        // ================================================================ 4. THEO MÁY
        const s4 = wb.addSheet('Theo máy', { freeze: { row: 4, col: 3 }, gridLines: false, tabColor: '7C3AED', printTitleRows: [3, 3] });
        const h4 = ['STT', 'Khoa / Phòng', 'Tên thiết bị', 'Số serial', 'Hãng SX', 'Năm SD', 'Loại máy', 'Tình trạng', 'Hạn kiểm định', 'Tình trạng kiểm định', 'Ngày theo dõi', 'Ngày có ghi', 'Ngày chưa ghi', 'Ngày có dùng', 'Tỷ lệ ngày có dùng', 'Tổng giờ', 'Thực tế (giờ)', 'Ước tính (giờ)', 'TB giờ / ngày dùng', 'TB giờ / tháng', 'Hiệu suất', 'Xếp loại'];
        s4.widths([6, 30, 32, 18, 16, 8, 16, 12, 12, 16, 10, 10, 10, 10, 11, 11, 11, 11, 11, 11, 11, 12]);
        s4.merge(0, 0, 0, h4.length - 1, `CHI TIẾT SỬ DỤNG TỪNG ${LABEL}`, S.title).height(0, 26);
        s4.merge(1, 0, 1, h4.length - 1, `${data.scopeName} — Kỳ báo cáo ${periodText}. Dùng nút lọc ở dòng tiêu đề để lọc theo khoa, loại máy, xếp loại...`, S.subtitle);
        s4.row(3, h4, S.th).height(3, 45);
        let r4 = 4;
        C.devices.forEach((d, i) => {
            const insSt = inspectionStatus(d.inspection, today);
            s4.row(r4, [i + 1, d.departmentName, d.name, d.serial, d.manufacturer, d.year, SUBTYPE[d.subtype], STATUS[d.status] || d.status || '', d.inspection && d.inspection.expiry ? vn(d.inspection.expiry) : '', insSt,
                d.m.serviceDays, d.m.recorded, d.m.missing, d.m.used, d.m.usedRate, r1(d.m.total), r1(d.m.actual), r1(d.m.est), r1(d.m.avgUsed), r1(d.m.perMonth), d.m.util, cls(d.m.util)],
                [S.tdC, S.td, S.td, S.td, S.td, S.tdC, S.td, S.tdC, S.tdC, insSt === 'Quá hạn' ? S.bad : S.tdC, S.int, S.int, d.m.missing ? S.bad : S.int, S.int, S.pct, S.num, S.num, S.num, S.num, S.num, S.pct, S.tdC]);
            r4++;
        });
        s4.opts.autoFilter = [3, 0, Math.max(r4 - 1, 4), h4.length - 1];
        if (r4 > 4) s4.cond({ type: 'dataBar', range: [4, 20, r4 - 1, 20], color: '5EA8A0' });

        // ================================================================ 5. MÁY x THÁNG
        const s5 = wb.addSheet('Máy x Tháng', { freeze: { row: 4, col: 3 }, gridLines: false, tabColor: '0891B2', printTitleRows: [3, 3] });
        s5.widths([28, 30, 16].concat(C.months.map(() => 11), [12]));
        const nm = C.months.length;
        s5.merge(0, 0, 0, nm + 3, `GIỜ SỬ DỤNG TỪNG ${LABEL} THEO THÁNG (giờ)`, S.title).height(0, 26);
        s5.merge(1, 0, 1, nm + 3, `${data.scopeName} — Kỳ báo cáo ${periodText}. Màu càng đậm = dùng càng nhiều.`, S.subtitle);
        s5.row(3, ['Khoa / Phòng', 'Tên thiết bị', 'Số serial'].concat(C.months.map(monthLabel), ['Tổng']), S.th).height(3, 32);
        let r5 = 4;
        C.devices.forEach(d => {
            s5.row(r5, [d.departmentName, d.name, d.serial].concat(C.months.map(k => r1(d.m.byMonth[k].total)), [r1(d.m.total)]), [S.td, S.td, S.td].concat(C.months.map(() => S.num), [S.totN])); r5++;
        });
        s5.row(r5, ['Tổng cộng', '', ''].concat(C.monthAgg.map(x => r1(x.total)), [r1(C.all.total)]), [S.totL, S.totL, S.totL].concat(C.months.map(() => S.totN), [S.totN]));
        if (r5 > 4) s5.cond({ type: 'colorScale', range: [4, 3, r5 - 1, nm + 2], colors: ['FFFFFF', '93C5FD'] });

        // ================================================================ 6. NHẬT KÝ THEO NGÀY
        const days = [];
        for (let d = data.from; d <= data.to; d = addDays(d, 1)) days.push(d);
        const s6 = wb.addSheet('Nhật ký theo ngày', { freeze: { row: 5, col: 3 }, gridLines: false, tabColor: '64748B', zoom: 90, noFit: true, printTitleRows: [3, 4] });
        s6.widths([26, 28, 15].concat(days.map(() => 4.6), [9]));
        s6.merge(0, 0, 0, 20, `SỐ GIỜ SỬ DỤNG TỪNG NGÀY — ${LABEL}`, S.title).height(0, 26);
        s6.merge(1, 0, 1, 20, 'Chú thích: ô thường = Khoa ghi nhận thực tế; ô TÍM CHỮ NGHIÊNG = số ước tính theo mô hình; ô hồng trống = chưa có số liệu; 0 = không sử dụng.', S.warn).height(1, 30);
        // Dòng tháng (gộp ô) + dòng ngày
        s6.merge(3, 0, 4, 0, 'Khoa / Phòng', S.th); s6.merge(3, 1, 4, 1, 'Tên thiết bị', S.th); s6.merge(3, 2, 4, 2, 'Số serial', S.th);
        let ci = 3;
        C.months.forEach(k => {
            const n = days.filter(d => d.startsWith(k)).length;
            if (n > 1) s6.merge(3, ci, 3, ci + n - 1, monthLabel(k), S.dayH); else s6.set(3, ci, monthLabel(k), S.dayH);
            ci += n;
        });
        s6.merge(3, ci, 4, ci, 'Tổng giờ', S.th);
        days.forEach((d, i) => s6.set(4, 3 + i, Number(d.slice(8, 10)), S.dayH));
        let r6 = 5;
        C.devices.forEach(dev => {
            s6.set(r6, 0, dev.departmentName, S.td); s6.set(r6, 1, dev.name, S.td); s6.set(r6, 2, dev.serial, S.td);
            days.forEach((d, i) => {
                const v = dev.m.daily.get(d);
                if (!v) { if (d >= dev.m.start) s6.set(r6, 3 + i, null, S.dayN); return; }
                const [h, est] = v;
                s6.set(r6, 3 + i, h, est ? (h ? S.dayE : S.dayEZ) : (h ? S.dayV : S.dayZ));
            });
            s6.set(r6, 3 + days.length, r1(dev.m.total), S.totN);
            r6++;
        });

        // ================================================================ 7. PHƯƠNG PHÁP
        const s7 = wb.addSheet('Phương pháp', { gridLines: false, tabColor: '94A3B8', portrait: true });
        s7.widths([34, 60, 16, 16]);
        s7.merge(0, 0, 0, 3, 'PHƯƠNG PHÁP TÍNH & GIẢI THÍCH SỐ LIỆU', S.title).height(0, 26);
        let r7 = 2;
        s7.merge(r7, 0, r7, 3, '1. Định nghĩa các chỉ số', S.section); r7++;
        const defs = [
            ['Ngày-máy theo dõi', 'Số ngày trong kỳ báo cáo mà máy đã có trong hệ thống (tính từ ngày bắt đầu kỳ hoặc ngày máy được thêm vào, tùy ngày nào muộn hơn).'],
            ['Tổng giờ sử dụng', 'Tổng số giờ máy chạy trong kỳ = giờ Khoa ghi nhận thực tế + giờ ước tính.'],
            ['Hiệu suất sử dụng (%)', 'Tổng giờ sử dụng ÷ (Số ngày-máy theo dõi × 24 giờ). Cho biết máy được dùng bao nhiêu phần trăm thời gian sẵn có.'],
            ['Tỷ lệ ngày có dùng (%)', 'Số ngày máy có chạy (giờ > 0) ÷ Số ngày-máy theo dõi.'],
            ['TB giờ / ngày dùng', 'Tổng giờ ÷ Số ngày có chạy máy: mỗi lần dùng máy chạy trung bình bao lâu.'],
            ['TB giờ / máy / tháng', 'Tổng giờ ÷ Số ngày-máy theo dõi × 30,4 (số ngày trung bình của 1 tháng).'],
            ['Xếp loại hiệu suất', 'Cao: ≥ 40%;  Trung bình: 20% – dưới 40%;  Thấp: 5% – dưới 20%;  Rất thấp: dưới 5% (ngưỡng nội bộ, có thể điều chỉnh).'],
            ['Ngày chưa ghi', 'Số ngày trong kỳ chưa có bất kỳ số liệu nào (cả thực tế và ước tính). Ô hồng trong sheet "Nhật ký theo ngày".'],
            ['Tình trạng kiểm định', 'So hạn kiểm định với ngày lập báo cáo: Quá hạn / Sắp hết hạn (≤ 60 ngày) / Còn hạn / Chưa có thông tin.']
        ];
        defs.forEach(([a, b]) => { s7.set(r7, 0, a, { font: { bold: true }, border: true, align: { v: 'top', wrap: true } }); s7.merge(r7, 1, r7, 3, b, S.td); s7.height(r7, 32); r7++; });
        r7++;
        if (data.model) {
            s7.merge(r7, 0, r7, 3, '2. Mô hình ước tính giờ sử dụng (áp dụng cho những ngày Khoa chưa ghi nhận)', S.section); r7++;
            s7.merge(r7, 0, r7, 3, 'Công thức cho 1 máy, 1 ngày: Giờ dùng = (Máy có được dùng trong ngày hay không, theo đặc điểm hoạt động của khoa) × (Số giờ dùng trong ngày, lấy ngẫu nhiên trong khoảng của khoa theo phân bố tam giác, làm tròn 0,5 giờ). Kỳ vọng giờ/tháng = Số ngày dùng trung bình/tháng × Số giờ hay gặp nhất. Số ngẫu nhiên được cố định theo số serial nên chạy lại vẫn ra cùng kết quả. Khi Khoa ghi số liệu thật cho ngày nào, số ước tính của ngày đó được thay thế.', S.note); s7.height(r7, 78); r7++;
            r7++;
            s7.row(r7, ['Nhóm khoa / Loại máy', 'Quy tắc mô phỏng', 'Ngày dùng TB / tháng', 'Giờ TB / máy / tháng'], S.th).height(r7, 32); r7++;
            data.model.profiles.forEach(p => {
                s7.merge(r7, 0, r7, 3, `${p.label} — ${p.basis}`, { font: { bold: true, color: NAVY }, fill: 'EFF6FF', border: true, align: { wrap: true, v: 'center' } }); s7.height(r7, 46); r7++;
                p.rows.forEach(row => {
                    s7.row(r7, [`   ${data.model.subtypes[row.subtype]}`, row.rule, row.expectedDaysPerMonth, row.expectedHoursPerMonth], [S.td, S.td, S.num, S.int]); s7.height(r7, 32); r7++;
                });
            });
            r7++;
            s7.merge(r7, 0, r7, 3, '3. Nguồn tham khảo', S.section); r7++;
            data.model.sources.forEach(src => { s7.merge(r7, 0, r7, 3, '• ' + src, S.note); s7.height(r7, 30); r7++; });
        }
        r7++;
        s7.merge(r7, 0, r7, 3, `Lập lúc ${vn(today)} bởi tài khoản ${data.generatedBy || ''} từ Hệ thống Quản lý Thiết bị Y tế. Số giờ ước tính chỉ mang tính tham khảo, cần được các Khoa đối chiếu và ghi nhận thực tế.`, S.note); s7.height(r7, 32);

        return wb;
    }

    return { build, compute, classify };
});

/* =====================================================================
   MiniXlsx — bộ tạo file Excel (.xlsx) gọn nhẹ, có định dạng và BIỂU ĐỒ GỐC của Excel
   (biểu đồ cột / thanh / đường, sửa được trong Excel). Cần JSZip để đóng gói file.
   Dùng được trong trình duyệt (window.MiniXlsx) và Node (require).
   ===================================================================== */
(function (root, factory) {
    const api = factory();
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    else root.MiniXlsx = api;
})(typeof self !== 'undefined' ? self : this, function () {
    'use strict';

    const esc = (s) => String(s)
        .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '')
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    function colName(c) { // 0 -> A
        let s = ''; c++;
        while (c > 0) { const m = (c - 1) % 26; s = String.fromCharCode(65 + m) + s; c = Math.floor((c - 1) / 26); }
        return s;
    }
    const ref = (r, c) => colName(c) + (r + 1);
    const absRef = (sheet, r1, c1, r2, c2) => `'${sheet.replace(/'/g, "''")}'!$${colName(c1)}$${r1 + 1}:$${colName(c2)}$${r2 + 1}`;
    const argb = (hex) => 'FF' + String(hex || '000000').replace('#', '').toUpperCase();

    // ------------------------------------------------------------------ STYLES
    class StyleBook {
        constructor(defaultFont) {
            this.fonts = [JSON.stringify({ name: defaultFont.name, size: defaultFont.size })];
            this.fills = ['none', 'gray125'];
            this.borders = ['none'];
            this.numFmts = [];
            this.xfs = [JSON.stringify({ font: 0, fill: 0, border: 0, numFmt: 0, align: null })];
            this.cache = new Map();
            this.defaultFont = defaultFont;
        }
        idx(list, key) { let i = list.indexOf(key); if (i < 0) { list.push(key); i = list.length - 1; } return i; }
        get(def = {}) {
            const key = JSON.stringify(def);
            if (this.cache.has(key)) return this.cache.get(key);
            const f = def.font || {};
            const font = this.idx(this.fonts, JSON.stringify({
                name: f.name || this.defaultFont.name, size: f.size || this.defaultFont.size,
                bold: !!f.bold, italic: !!f.italic, color: f.color || null, underline: !!f.underline
            }));
            const fill = def.fill ? this.idx(this.fills, def.fill.replace('#', '').toUpperCase()) : 0;
            const border = def.border ? this.idx(this.borders, JSON.stringify(def.border === true ? { all: 'thin', color: 'BFC7D5' } : def.border)) : 0;
            let numFmt = 0;
            if (def.numFmt) {
                const builtin = { '0': 1, '0.00': 2, '#,##0': 3, '#,##0.00': 4, '0%': 9, '0.00%': 10, '@': 49 };
                numFmt = builtin[def.numFmt] !== undefined ? builtin[def.numFmt] : 164 + this.idx(this.numFmts, def.numFmt);
            }
            this.xfs.push(JSON.stringify({ font, fill, border, numFmt, align: def.align || null }));
            const id = this.xfs.length - 1;
            this.cache.set(key, id);
            return id;
        }
        xml() {
            const fontXml = this.fonts.map(k => {
                const f = JSON.parse(k);
                return `<font>${f.bold ? '<b/>' : ''}${f.italic ? '<i/>' : ''}${f.underline ? '<u/>' : ''}<sz val="${f.size}"/>${f.color ? `<color rgb="${argb(f.color)}"/>` : '<color theme="1"/>'}<name val="${esc(f.name)}"/><family val="1"/></font>`;
            }).join('');
            const fillXml = this.fills.map(k => k === 'none' || k === 'gray125'
                ? `<fill><patternFill patternType="${k}"/></fill>`
                : `<fill><patternFill patternType="solid"><fgColor rgb="${argb(k)}"/><bgColor indexed="64"/></patternFill></fill>`).join('');
            const side = (name, b) => {
                const st = b[name] || b.all;
                return st ? `<${name} style="${st}"><color rgb="${argb(b.color || 'BFC7D5')}"/></${name}>` : `<${name}/>`;
            };
            const borderXml = this.borders.map(k => {
                if (k === 'none') return '<border><left/><right/><top/><bottom/><diagonal/></border>';
                const b = JSON.parse(k);
                return `<border>${side('left', b)}${side('right', b)}${side('top', b)}${side('bottom', b)}<diagonal/></border>`;
            }).join('');
            const xfXml = this.xfs.map(k => {
                const x = JSON.parse(k);
                const a = x.align;
                const alignXml = a ? `<alignment${a.h ? ` horizontal="${a.h}"` : ''}${a.v ? ` vertical="${a.v}"` : ''}${a.wrap ? ' wrapText="1"' : ''}${a.indent ? ` indent="${a.indent}"` : ''}${a.rotate ? ` textRotation="${a.rotate}"` : ''}/>` : '';
                return `<xf numFmtId="${x.numFmt}" fontId="${x.font}" fillId="${x.fill}" borderId="${x.border}" xfId="0"${x.numFmt ? ' applyNumberFormat="1"' : ''}${x.font ? ' applyFont="1"' : ''}${x.fill ? ' applyFill="1"' : ''}${x.border ? ' applyBorder="1"' : ''}${a ? ' applyAlignment="1"' : ''}>${alignXml}</xf>`;
            }).join('');
            const numFmtXml = this.numFmts.length
                ? `<numFmts count="${this.numFmts.length}">${this.numFmts.map((f, i) => `<numFmt numFmtId="${164 + i}" formatCode="${esc(f)}"/>`).join('')}</numFmts>` : '';
            return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">${numFmtXml}<fonts count="${this.fonts.length}">${fontXml}</fonts><fills count="${this.fills.length}">${fillXml}</fills><borders count="${this.borders.length}">${borderXml}</borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="${this.xfs.length}">${xfXml}</cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles><dxfs count="0"/><tableStyles count="0" defaultTableStyle="TableStyleMedium2" defaultPivotStyle="PivotStyleLight16"/></styleSheet>`;
        }
    }

    // ------------------------------------------------------------------ SHEET
    class Sheet {
        constructor(wb, name, opts = {}) {
            this.wb = wb;
            this.name = name.slice(0, 31).replace(/[\\/?*[\]:]/g, '-');
            this.rows = new Map();     // r -> Map(c -> {v, s, f})
            this.heights = new Map();
            this.cols = [];            // {min,max,width}
            this.merges = [];
            this.charts = [];
            this.conditional = [];
            this.opts = opts;          // freeze:{row,col}, tabColor, landscape, gridLines(false), autoFilter, printTitleRows:[r1,r2]
        }
        set(r, c, v, style, formula) {
            if (!this.rows.has(r)) this.rows.set(r, new Map());
            this.rows.get(r).set(c, { v, s: style ? this.wb.style(style) : 0, f: formula });
            return this;
        }
        // Ghi 1 dòng bắt đầu từ cột c0; styles là 1 style chung hoặc mảng
        row(r, values, styles, c0 = 0) {
            values.forEach((v, i) => this.set(r, c0 + i, v, Array.isArray(styles) ? styles[i] : styles));
            return this;
        }
        width(c, w) { this.cols.push({ min: c + 1, max: c + 1, width: w }); return this; }
        widths(arr, c0 = 0) { arr.forEach((w, i) => this.width(c0 + i, w)); return this; }
        height(r, h) { this.heights.set(r, h); return this; }
        merge(r1, c1, r2, c2, v, style) {
            this.merges.push(`${ref(r1, c1)}:${ref(r2, c2)}`);
            if (v !== undefined) this.set(r1, c1, v, style);
            if (style) for (let r = r1; r <= r2; r++) for (let c = c1; c <= c2; c++) if (r !== r1 || c !== c1) this.set(r, c, null, style);
            return this;
        }
        // Định dạng có điều kiện: { type:'colorScale', range:[r1,c1,r2,c2], colors:['FFFFFF','5B8DEF'] } | { type:'dataBar', range, color }
        cond(rule) { this.conditional.push(rule); return this; }
        // Biểu đồ: { type:'bar'|'line', dir:'col'|'bar', stacked, title, cats:[r1,c1,r2,c2], series:[{name, ref:[r1,c1,r2,c2], color}],
        //            from:{row,col}, to:{row,col}, yTitle, numFmt, percent, dataLabels }
        chart(def) { this.charts.push(def); return this; }
        valueAt(r, c) { const row = this.rows.get(r); const cell = row && row.get(c); return cell ? cell.v : null; }

        xml(sheetIndex, drawingRelId) {
            const o = this.opts;
            let maxR = 0, maxC = 0;
            this.rows.forEach((cols, r) => { maxR = Math.max(maxR, r); cols.forEach((_, c) => { maxC = Math.max(maxC, c); }); });
            const sheetPr = `<sheetPr>${o.tabColor ? `<tabColor rgb="${argb(o.tabColor)}"/>` : ''}${o.noFit ? '' : '<pageSetUpPr fitToPage="1"/>'}</sheetPr>`;
            let pane = '';
            if (o.freeze && (o.freeze.row || o.freeze.col)) {
                const fr = o.freeze.row || 0, fc = o.freeze.col || 0;
                const active = fr && fc ? 'bottomRight' : (fr ? 'bottomLeft' : 'topRight');
                pane = `<pane${fc ? ` xSplit="${fc}"` : ''}${fr ? ` ySplit="${fr}"` : ''} topLeftCell="${ref(fr, fc)}" activePane="${active}" state="frozen"/><selection pane="${active}" activeCell="${ref(fr, fc)}" sqref="${ref(fr, fc)}"/>`;
            }
            const views = `<sheetViews><sheetView workbookViewId="0"${sheetIndex === 0 ? ' tabSelected="1"' : ''}${o.gridLines === false ? ' showGridLines="0"' : ''}${o.zoom ? ` zoomScale="${o.zoom}"` : ''}>${pane}</sheetView></sheetViews>`;
            const colsXml = this.cols.length ? `<cols>${this.cols.sort((a, b) => a.min - b.min).map(c => `<col min="${c.min}" max="${c.max}" width="${c.width}" customWidth="1"/>`).join('')}</cols>` : '';
            const rowKeys = [...new Set([...this.rows.keys(), ...this.heights.keys()])].sort((a, b) => a - b);
            const rowsXml = rowKeys.map(r => {
                const cols = this.rows.get(r) || new Map();
                const h = this.heights.get(r);
                const cells = [...cols.keys()].sort((a, b) => a - b).map(c => {
                    const { v, s, f } = cols.get(c);
                    const a = `r="${ref(r, c)}"${s ? ` s="${s}"` : ''}`;
                    if (f) return `<c ${a}><f>${esc(f)}</f>${typeof v === 'number' && isFinite(v) ? `<v>${v}</v>` : ''}</c>`;
                    if (v === null || v === undefined || v === '') return `<c ${a}/>`;
                    if (typeof v === 'number') return isFinite(v) ? `<c ${a}><v>${v}</v></c>` : `<c ${a}/>`;
                    if (typeof v === 'boolean') return `<c ${a} t="b"><v>${v ? 1 : 0}</v></c>`;
                    return `<c ${a} t="inlineStr"><is><t xml:space="preserve">${esc(v)}</t></is></c>`;
                }).join('');
                return `<row r="${r + 1}"${h ? ` ht="${h}" customHeight="1"` : ''}>${cells}</row>`;
            }).join('');
            const autoFilter = o.autoFilter ? `<autoFilter ref="${ref(o.autoFilter[0], o.autoFilter[1])}:${ref(o.autoFilter[2], o.autoFilter[3])}"/>` : '';
            const merges = this.merges.length ? `<mergeCells count="${this.merges.length}">${this.merges.map(m => `<mergeCell ref="${m}"/>`).join('')}</mergeCells>` : '';
            let prio = 1;
            const cf = this.conditional.map(rule => {
                const [r1, c1, r2, c2] = rule.range;
                const sq = `${ref(r1, c1)}:${ref(r2, c2)}`;
                if (rule.type === 'colorScale') {
                    const cols = rule.colors || ['FFFFFF', '5B8DEF'];
                    return `<conditionalFormatting sqref="${sq}"><cfRule type="colorScale" priority="${prio++}"><colorScale><cfvo type="min"/><cfvo type="max"/>${cols.map(c => `<color rgb="${argb(c)}"/>`).join('')}</colorScale></cfRule></conditionalFormatting>`;
                }
                return `<conditionalFormatting sqref="${sq}"><cfRule type="dataBar" priority="${prio++}"><dataBar><cfvo type="num" val="0"/><cfvo type="max"/><color rgb="${argb(rule.color || '638EC6')}"/></dataBar></cfRule></conditionalFormatting>`;
            }).join('');
            const page = `<printOptions horizontalCentered="1"/><pageMargins left="0.4" right="0.4" top="0.5" bottom="0.5" header="0.3" footer="0.3"/><pageSetup paperSize="9" orientation="${o.portrait ? 'portrait' : 'landscape'}"${o.noFit ? '' : ' fitToWidth="1" fitToHeight="0"'}/><headerFooter><oddFooter>&amp;L&amp;8${esc(this.wb.footer || '')}&amp;R&amp;8Trang &amp;P/&amp;N</oddFooter></headerFooter>`;
            const drawing = drawingRelId ? `<drawing r:id="${drawingRelId}"/>` : '';
            return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">${sheetPr}<dimension ref="A1:${ref(maxR, maxC)}"/>${views}<sheetFormatPr defaultRowHeight="15"/>${colsXml}<sheetData>${rowsXml}</sheetData>${autoFilter}${merges}${cf}${page}${drawing}</worksheet>`;
        }
    }

    // ------------------------------------------------------------------ CHART XML
    function chartXml(sheet, def) {
        const sname = sheet.name;
        const NS = 'xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"';
        const font = (sz, bold, color) => `<a:defRPr sz="${sz}" b="${bold ? 1 : 0}"><a:solidFill><a:srgbClr val="${color || '404A5A'}"/></a:solidFill><a:latin typeface="Times New Roman"/><a:cs typeface="Times New Roman"/></a:defRPr>`;
        const txPr = (sz, bold, color, rot) => `<c:txPr><a:bodyPr${rot !== undefined ? ` rot="${rot}" vert="horz"` : ''}/><a:lstStyle/><a:p><a:pPr>${font(sz, bold, color)}</a:pPr><a:endParaRPr lang="vi-VN"/></a:p></c:txPr>`;
        const titleXml = (text, sz = 1300) => `<c:title><c:tx><c:rich><a:bodyPr/><a:lstStyle/><a:p><a:pPr>${font(sz, true, '1E293B')}</a:pPr><a:r><a:rPr lang="vi-VN" sz="${sz}" b="1"><a:solidFill><a:srgbClr val="1E293B"/></a:solidFill><a:latin typeface="Times New Roman"/></a:rPr><a:t>${esc(text)}</a:t></a:r></a:p></c:rich></c:tx><c:overlay val="0"/></c:title>`;
        const [cr1, cc1, cr2, cc2] = def.cats;
        const catVals = [];
        for (let r = cr1; r <= cr2; r++) for (let c = cc1; c <= cc2; c++) catVals.push(sheet.valueAt(r, c));
        const strCache = (vals) => `<c:strCache><c:ptCount val="${vals.length}"/>${vals.map((v, i) => `<c:pt idx="${i}"><c:v>${esc(v === null || v === undefined ? '' : v)}</c:v></c:pt>`).join('')}</c:strCache>`;
        const numCache = (vals, fmt) => `<c:numCache><c:formatCode>${esc(fmt || 'General')}</c:formatCode><c:ptCount val="${vals.length}"/>${vals.map((v, i) => typeof v === 'number' && isFinite(v) ? `<c:pt idx="${i}"><c:v>${v}</c:v></c:pt>` : '').join('')}</c:numCache>`;
        const numFmt = def.numFmt || (def.percent ? '0%' : '#,##0');
        const isLine = def.type === 'line';
        const series = def.series.map((s, i) => {
            const [r1, c1, r2, c2] = s.ref;
            const vals = [];
            for (let r = r1; r <= r2; r++) for (let c = c1; c <= c2; c++) vals.push(sheet.valueAt(r, c));
            const color = (s.color || '2563EB').replace('#', '');
            const sp = isLine
                ? `<c:spPr><a:ln w="28575" cap="rnd"><a:solidFill><a:srgbClr val="${color}"/></a:solidFill><a:round/></a:ln></c:spPr><c:marker><c:symbol val="circle"/><c:size val="6"/><c:spPr><a:solidFill><a:srgbClr val="${color}"/></a:solidFill><a:ln w="9525"><a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill></a:ln></c:spPr></c:marker>`
                : `<c:spPr><a:solidFill><a:srgbClr val="${color}"/></a:solidFill><a:ln w="9525"><a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill></a:ln></c:spPr><c:invertIfNegative val="0"/>`;
            const labels = def.dataLabels
                ? `<c:dLbls><c:numFmt formatCode="${esc(numFmt)}" sourceLinked="0"/><c:spPr><a:noFill/><a:ln><a:noFill/></a:ln></c:spPr>${txPr(800, false, '404A5A')}<c:dLblPos val="${isLine ? 't' : (def.stacked ? 'ctr' : 'outEnd')}"/><c:showLegendKey val="0"/><c:showVal val="1"/><c:showCatName val="0"/><c:showSerName val="0"/><c:showPercent val="0"/><c:showBubbleSize val="0"/></c:dLbls>`
                : '';
            return `<c:ser><c:idx val="${i}"/><c:order val="${i}"/><c:tx><c:v>${esc(s.name)}</c:v></c:tx>${sp}${labels}<c:cat><c:strRef><c:f>${esc(absRef(sname, cr1, cc1, cr2, cc2))}</c:f>${strCache(catVals)}</c:strRef></c:cat><c:val><c:numRef><c:f>${esc(absRef(sname, r1, c1, r2, c2))}</c:f>${numCache(vals, numFmt)}</c:numRef></c:val>${isLine ? '<c:smooth val="0"/>' : ''}</c:ser>`;
        }).join('');
        const plot = isLine
            ? `<c:lineChart><c:grouping val="standard"/><c:varyColors val="0"/>${series}<c:marker val="1"/><c:axId val="111"/><c:axId val="222"/></c:lineChart>`
            : `<c:barChart><c:barDir val="${def.dir === 'bar' ? 'bar' : 'col'}"/><c:grouping val="${def.stacked ? 'stacked' : 'clustered'}"/><c:varyColors val="0"/>${series}<c:gapWidth val="${def.gapWidth || 60}"/>${def.stacked ? '<c:overlap val="100"/>' : ''}<c:axId val="111"/><c:axId val="222"/></c:barChart>`;
        const gridColor = 'E5E9F0';
        const catPos = def.dir === 'bar' ? 'l' : 'b', valPos = def.dir === 'bar' ? 'b' : 'l';
        const catAx = `<c:catAx><c:axId val="111"/><c:scaling><c:orientation val="${def.dir === 'bar' ? 'maxMin' : 'minMax'}"/></c:scaling><c:delete val="0"/><c:axPos val="${catPos}"/><c:numFmt formatCode="General" sourceLinked="0"/><c:majorTickMark val="none"/><c:minorTickMark val="none"/><c:tickLblPos val="nextTo"/><c:spPr><a:ln w="9525"><a:solidFill><a:srgbClr val="BFC7D5"/></a:solidFill></a:ln></c:spPr>${txPr(850, false, '404A5A', def.rotateLabels ? -2700000 : undefined)}<c:crossAx val="222"/><c:crosses val="autoZero"/><c:auto val="1"/><c:lblAlgn val="ctr"/><c:lblOffset val="100"/><c:noMultiLvlLbl val="0"/></c:catAx>`;
        const yTitle = def.yTitle ? `<c:title><c:tx><c:rich><a:bodyPr${def.dir === 'bar' ? '' : ' rot="-5400000" vert="horz"'}/><a:lstStyle/><a:p><a:pPr>${font(850, false, '5B6472')}</a:pPr><a:r><a:rPr lang="vi-VN" sz="850"><a:solidFill><a:srgbClr val="5B6472"/></a:solidFill></a:rPr><a:t>${esc(def.yTitle)}</a:t></a:r></a:p></c:rich></c:tx><c:overlay val="0"/></c:title>` : '';
        const valAx = `<c:valAx><c:axId val="222"/><c:scaling><c:orientation val="minMax"/>${def.max !== undefined ? `<c:max val="${def.max}"/>` : ''}<c:min val="0"/></c:scaling><c:delete val="0"/><c:axPos val="${valPos}"/><c:majorGridlines><c:spPr><a:ln w="6350"><a:solidFill><a:srgbClr val="${gridColor}"/></a:solidFill></a:ln></c:spPr></c:majorGridlines>${yTitle}<c:numFmt formatCode="${esc(numFmt)}" sourceLinked="0"/><c:majorTickMark val="none"/><c:minorTickMark val="none"/><c:tickLblPos val="nextTo"/><c:spPr><a:ln><a:noFill/></a:ln></c:spPr>${txPr(850, false, '5B6472')}<c:crossAx val="111"/><c:crosses val="${def.dir === 'bar' ? 'max' : 'autoZero'}"/><c:crossBetween val="between"/></c:valAx>`;
        const legend = def.series.length > 1 ? `<c:legend><c:legendPos val="b"/><c:overlay val="0"/>${txPr(900, false, '404A5A')}</c:legend>` : '';
        return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<c:chartSpace ${NS}><c:roundedCorners val="0"/><c:chart>${def.title ? titleXml(def.title) : ''}<c:autoTitleDeleted val="${def.title ? 0 : 1}"/><c:plotArea><c:layout/>${plot}${catAx}${valAx}<c:spPr><a:noFill/><a:ln><a:noFill/></a:ln></c:spPr></c:plotArea>${legend}<c:plotVisOnly val="1"/><c:dispBlanksAs val="gap"/></c:chart><c:spPr><a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill><a:ln w="9525"><a:solidFill><a:srgbClr val="D9DEE7"/></a:solidFill></a:ln></c:spPr><c:printSettings><c:headerFooter/><c:pageMargins b="0.75" l="0.7" r="0.7" t="0.75" header="0.3" footer="0.3"/><c:pageSetup/></c:printSettings></c:chartSpace>`;
    }

    function drawingXml(charts, firstChartNo) {
        const anchors = charts.map((def, i) => `<xdr:twoCellAnchor editAs="oneCell"><xdr:from><xdr:col>${def.from.col}</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>${def.from.row}</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:from><xdr:to><xdr:col>${def.to.col}</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>${def.to.row}</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:to><xdr:graphicFrame macro=""><xdr:nvGraphicFramePr><xdr:cNvPr id="${i + 2}" name="Biểu đồ ${firstChartNo + i}"/><xdr:cNvGraphicFramePr/></xdr:nvGraphicFramePr><xdr:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/></xdr:xfrm><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/chart"><c:chart xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" r:id="rId${i + 1}"/></a:graphicData></a:graphic></xdr:graphicFrame><xdr:clientData/></xdr:twoCellAnchor>`).join('');
        return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">${anchors}</xdr:wsDr>`;
    }

    // ------------------------------------------------------------------ WORKBOOK
    class Workbook {
        constructor(opts = {}) {
            this.sheets = [];
            this.styles = new StyleBook(opts.font || { name: 'Times New Roman', size: 11 });
            this.title = opts.title || '';
            this.author = opts.author || '';
            this.footer = opts.footer || '';
        }
        style(def) { return typeof def === 'number' ? def : this.styles.get(def); }
        addSheet(name, opts) { const s = new Sheet(this, name, opts); this.sheets.push(s); return s; }

        files() {
            const files = {};
            const ct = [];
            const wbRels = [];
            let chartNo = 1, drawingNo = 1;
            this.sheets.forEach((sh, i) => {
                const n = i + 1;
                let drawingRel = null;
                if (sh.charts.length) {
                    const d = drawingNo++;
                    drawingRel = 'rId1';
                    files[`xl/worksheets/_rels/sheet${n}.xml.rels`] = rels([{ id: 'rId1', type: 'drawing', target: `../drawings/drawing${d}.xml` }]);
                    const first = chartNo;
                    const chartRels = sh.charts.map((def, k) => {
                        const no = chartNo++;
                        files[`xl/charts/chart${no}.xml`] = chartXml(sh, def);
                        ct.push(`<Override PartName="/xl/charts/chart${no}.xml" ContentType="application/vnd.openxmlformats-officedocument.drawingml.chart+xml"/>`);
                        return { id: `rId${k + 1}`, type: 'chart', target: `../charts/chart${no}.xml` };
                    });
                    files[`xl/drawings/drawing${d}.xml`] = drawingXml(sh.charts, first);
                    files[`xl/drawings/_rels/drawing${d}.xml.rels`] = rels(chartRels);
                    ct.push(`<Override PartName="/xl/drawings/drawing${d}.xml" ContentType="application/vnd.openxmlformats-officedocument.drawing+xml"/>`);
                }
                files[`xl/worksheets/sheet${n}.xml`] = sh.xml(i, drawingRel);
                ct.push(`<Override PartName="/xl/worksheets/sheet${n}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`);
                wbRels.push({ id: `rId${n}`, type: 'worksheet', target: `worksheets/sheet${n}.xml` });
            });
            wbRels.push({ id: `rId${this.sheets.length + 1}`, type: 'styles', target: 'styles.xml' });
            const definedNames = this.sheets.map((sh, i) => {
                const out = [];
                if (sh.opts.printTitleRows) out.push(`<definedName name="_xlnm.Print_Titles" localSheetId="${i}">'${sh.name.replace(/'/g, "''")}'!$${sh.opts.printTitleRows[0] + 1}:$${sh.opts.printTitleRows[1] + 1}</definedName>`);
                if (sh.opts.autoFilter) { const a = sh.opts.autoFilter; out.push(`<definedName name="_xlnm._FilterDatabase" localSheetId="${i}" hidden="1">${esc(absRef(sh.name, a[0], a[1], a[2], a[3]))}</definedName>`); }
                return out.join('');
            }).join('');
            files['xl/workbook.xml'] = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><bookViews><workbookView xWindow="0" yWindow="0" windowWidth="28800" windowHeight="15000" activeTab="0"/></bookViews><sheets>${this.sheets.map((sh, i) => `<sheet name="${esc(sh.name)}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join('')}</sheets>${definedNames ? `<definedNames>${definedNames}</definedNames>` : ''}<calcPr calcId="191029"/></workbook>`;
            files['xl/_rels/workbook.xml.rels'] = rels(wbRels);
            files['xl/styles.xml'] = this.styles.xml();
            files['_rels/.rels'] = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/></Relationships>`;
            const now = new Date().toISOString().replace(/\.\d+Z$/, 'Z');
            files['docProps/core.xml'] = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>${esc(this.title)}</dc:title><dc:creator>${esc(this.author)}</dc:creator><cp:lastModifiedBy>${esc(this.author)}</cp:lastModifiedBy><dcterms:created xsi:type="dcterms:W3CDTF">${now}</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">${now}</dcterms:modified></cp:coreProperties>`;
            files['docProps/app.xml'] = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>Microsoft Excel</Application></Properties>`;
            files['[Content_Types].xml'] = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/><Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>${ct.join('')}</Types>`;
            return files;
        }

        // type: 'blob' (trình duyệt) | 'nodebuffer' (Node)
        async generate(JSZipLib, type = 'blob') {
            const zip = new JSZipLib();
            const files = this.files();
            // [Content_Types].xml nên đứng đầu gói
            zip.file('[Content_Types].xml', files['[Content_Types].xml']);
            Object.keys(files).filter(k => k !== '[Content_Types].xml').forEach(k => zip.file(k, files[k]));
            return zip.generateAsync({
                type, compression: 'DEFLATE', compressionOptions: { level: 6 },
                mimeType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
            });
        }
    }

    function rels(list) {
        const T = {
            worksheet: 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet',
            styles: 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles',
            drawing: 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/drawing',
            chart: 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart'
        };
        return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${list.map(r => `<Relationship Id="${r.id}" Type="${T[r.type]}" Target="${r.target}"/>`).join('')}</Relationships>`;
    }

    return { Workbook, colName, ref };
});

// =================================================================
// THỐNG KÊ THIẾT BỊ THEO NHÓM (máy thở, máy gây mê, monitor, giường...)
// - Tài khoản Khoa: chỉ thống kê khoa của mình
// - Admin / Kỹ sư: toàn viện hoặc từng khoa
// =================================================================
const express = require('express');
const router = express.Router();
const Equipment = require('../models/Equipment');
const departments = require('../data/departments');
const { authenticateToken, isAdmin } = require('../middleware/auth');
const { effectiveCategory, isValidCategory, detectCategory, CATEGORY_MAP, OTHER } = require('../utils/category');

const STATUSES = ['active', 'maintenance', 'inactive'];
const CATEGORY_ORDER = Object.keys(CATEGORY_MAP);
const byNameVi = (a, b) => String(a.name || '').localeCompare(String(b.name || ''), 'vi');

function resolveScope(req) {
    if (req.user.role === 'user') return { dept: req.user.departmentKey };
    if (req.user.role !== 'admin' && req.user.role !== 'technician') return { error: 'Không có quyền truy cập.', status: 403 };
    const v = req.query.dept;
    if (!v || v === 'all') return { dept: 'all' };
    if (!departments[v]) return { error: 'Khoa/phòng không hợp lệ.', status: 400 };
    return { dept: v };
}

const emptyCounts = () => ({ total: 0, active: 0, maintenance: 0, inactive: 0, unknown: 0 });
function addStatus(counts, status) {
    counts.total++;
    if (STATUSES.includes(status)) counts[status]++; else counts.unknown++;
}
// Gom tên thiết bị gần giống nhau (bỏ khoảng trắng thừa, không phân biệt hoa thường)
const modelKey = (name) => String(name || '').trim().replace(/\s+/g, ' ').toLowerCase();

// GET /api/stats/equipment?dept=all|icu
router.get('/api/stats/equipment', authenticateToken, async (req, res) => {
    try {
        const s = resolveScope(req);
        if (s.error) return res.status(s.status).json({ message: s.error });
        const query = s.dept === 'all' ? {} : { department: s.dept };
        const list = await Equipment.find(query).select('name status department category manufacturer').lean();

        const overall = emptyCounts();
        const catMap = new Map();
        const deptMap = new Map();
        for (const eq of list) {
            const cat = effectiveCategory(eq);
            addStatus(overall, eq.status);

            if (!catMap.has(cat)) catMap.set(cat, { ...emptyCounts(), models: new Map(), departments: new Map() });
            const c = catMap.get(cat);
            addStatus(c, eq.status);
            const mk = modelKey(eq.name);
            if (!c.models.has(mk)) c.models.set(mk, { name: String(eq.name || '').trim(), manufacturers: new Set(), ...emptyCounts() });
            const m = c.models.get(mk);
            addStatus(m, eq.status);
            if (eq.manufacturer) m.manufacturers.add(String(eq.manufacturer).trim());
            c.departments.set(eq.department, (c.departments.get(eq.department) || 0) + 1);

            if (!deptMap.has(eq.department)) deptMap.set(eq.department, { ...emptyCounts(), categories: {} });
            const d = deptMap.get(eq.department);
            addStatus(d, eq.status);
            d.categories[cat] = (d.categories[cat] || 0) + 1;
        }

        const categories = [...catMap.entries()].map(([key, c]) => {
            const def = CATEGORY_MAP[key] || CATEGORY_MAP[OTHER];
            return {
                key, label: def.label, icon: def.icon,
                total: c.total, active: c.active, maintenance: c.maintenance, inactive: c.inactive, unknown: c.unknown,
                models: [...c.models.values()]
                    .map(m => ({ name: m.name, manufacturers: [...m.manufacturers].slice(0, 5), total: m.total, active: m.active, maintenance: m.maintenance, inactive: m.inactive }))
                    .sort((a, b) => b.total - a.total || a.name.localeCompare(b.name, 'vi')),
                departments: [...c.departments.entries()]
                    .map(([k, n]) => ({ key: k, name: departments[k] || k, total: n }))
                    .sort((a, b) => b.total - a.total)
            };
        }).sort((a, b) => (a.key === OTHER) - (b.key === OTHER) || b.total - a.total || CATEGORY_ORDER.indexOf(a.key) - CATEGORY_ORDER.indexOf(b.key));

        const byDepartment = [...deptMap.entries()]
            .map(([key, d]) => ({ key, name: departments[key] || key, total: d.total, active: d.active, maintenance: d.maintenance, inactive: d.inactive, categories: d.categories }))
            .sort((a, b) => a.name.localeCompare(b.name, 'vi'));

        res.json({
            scope: s.dept,
            scopeName: s.dept === 'all' ? 'Toàn viện' : (departments[s.dept] || s.dept),
            overall,
            categories,
            byDepartment
        });
    } catch (error) {
        console.error('Lỗi khi thống kê thiết bị:', error);
        res.status(500).json({ message: 'Lỗi server khi thống kê thiết bị.' });
    }
});

// Danh sách thiết bị của một nhóm (để xem chi tiết khi bấm vào thẻ thống kê)
// GET /api/stats/equipment/items?dept=all|icu&category=may_tho&status=active
router.get('/api/stats/equipment/items', authenticateToken, async (req, res) => {
    try {
        const s = resolveScope(req);
        if (s.error) return res.status(s.status).json({ message: s.error });
        const query = s.dept === 'all' ? {} : { department: s.dept };
        if (req.query.status && STATUSES.includes(req.query.status)) query.status = req.query.status;
        const list = await Equipment.find(query).select('name serial status department category manufacturer year').lean();
        const cat = req.query.category;
        const items = list
            .map(eq => ({
                _id: eq._id, name: eq.name, serial: eq.serial, status: eq.status, manufacturer: eq.manufacturer, year: eq.year,
                department: eq.department, departmentName: departments[eq.department] || eq.department,
                categoryKey: effectiveCategory(eq), categoryAuto: !eq.category
            }))
            .filter(eq => !cat || cat === 'all' || eq.categoryKey === cat)
            .sort((a, b) => a.departmentName.localeCompare(b.departmentName, 'vi') || byNameVi(a, b));
        res.json(items);
    } catch (error) {
        console.error('Lỗi khi lấy danh sách thiết bị theo nhóm:', error);
        res.status(500).json({ message: 'Lỗi server.' });
    }
});

// Admin đổi nhanh nhóm của một thiết bị (category rỗng = quay về tự nhận diện theo tên)
// PUT /api/equipment-category/:id  { category }
router.put('/api/equipment-category/:id', authenticateToken, isAdmin, async (req, res) => {
    try {
        if (!/^[a-f0-9]{24}$/i.test(String(req.params.id))) return res.status(400).json({ message: 'Thiết bị không hợp lệ.' });
        const category = String(req.body.category || '');
        if (category && !isValidCategory(category)) return res.status(400).json({ message: 'Nhóm thiết bị không hợp lệ.' });
        const eq = await Equipment.findById(req.params.id);
        if (!eq) return res.status(404).json({ message: 'Không tìm thấy thiết bị.' });
        eq.category = category;
        await eq.save();
        const key = effectiveCategory(eq);
        res.json({ message: `Đã chuyển "${eq.name}" sang nhóm ${CATEGORY_MAP[key].label}${category ? '' : ' (tự nhận diện)'}.`, categoryKey: key, categoryAuto: !category, detected: detectCategory(eq.name) });
    } catch (error) {
        console.error('Lỗi khi đổi nhóm thiết bị:', error);
        res.status(500).json({ message: 'Lỗi server.' });
    }
});

module.exports = router;

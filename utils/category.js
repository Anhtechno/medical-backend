// Nhận diện NHÓM THIẾT BỊ (máy thở, monitor, giường...) từ tên thiết bị.
const CATEGORIES = require('../config/categories');
const { stripAccents } = require('./search');

const CATEGORY_KEYS = new Set(CATEGORIES.map(c => c.key));
const CATEGORY_MAP = Object.fromEntries(CATEGORIES.map(c => [c.key, c]));
const OTHER = 'khac';

// Chuẩn hóa: bỏ dấu, chữ thường, mọi ký tự không phải chữ/số -> khoảng trắng
function normalizeName(str) {
    return ' ' + stripAccents(str).replace(/[^a-z0-9]+/g, ' ').trim() + ' ';
}

// Biên dịch từ khóa thành regex khớp theo từ trọn vẹn (hoặc phần đầu từ nếu có dấu *)
const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const RULES = CATEGORIES.filter(c => c.key !== OTHER).map(c => ({
    key: c.key,
    patterns: (c.keywords || []).map(kw => {
        const prefix = kw.endsWith('*');
        const words = normalizeName(prefix ? kw.slice(0, -1) : kw).trim();
        return new RegExp(' ' + escape(words) + (prefix ? '' : ' '));
    })
}));

function detectCategory(name) {
    const n = normalizeName(name);
    for (const rule of RULES) {
        if (rule.patterns.some(re => re.test(n))) return rule.key;
    }
    return OTHER;
}

// Nhóm thực tế của thiết bị: Admin đã gán thì dùng, chưa gán thì tự nhận diện theo tên
function effectiveCategory(eq) {
    if (eq && eq.category && CATEGORY_KEYS.has(eq.category)) return eq.category;
    return detectCategory(eq && eq.name);
}

const isValidCategory = (key) => CATEGORY_KEYS.has(key);
const publicCategories = () => CATEGORIES.map(({ key, label, icon }) => ({ key, label, icon }));

module.exports = { detectCategory, effectiveCategory, isValidCategory, publicCategories, CATEGORY_MAP, OTHER };

    document.addEventListener('DOMContentLoaded', function() {
        const API_BASE_URL = 'https://quanlythietbi-anh.onrender.com';
        // BẢO MẬT: escape dữ liệu text do người dùng nhập (vd: mô tả sự cố gửi qua QR công khai)
        // trước khi chèn vào innerHTML, để tránh HTML/script lạ chạy trong trình duyệt (XSS).
        function escapeHtml(str) {
            if (str === null || str === undefined) return '';
            return String(str)
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
        }
        // --- Tiện ích ngày/tuần theo GIỜ VIỆT NAM (khớp với cách tính ở server) ---
        function vnTodayStr() { return new Date(Date.now() + 7 * 3600 * 1000).toISOString().slice(0, 10); }
        function addDaysStr(s, n) {
            const [y, m, d] = s.split('-').map(Number);
            return new Date(Date.UTC(y, m - 1, d + n)).toISOString().slice(0, 10);
        }
        function weekStartOfStr(s) { // ngày THỨ HAI của tuần chứa ngày s
            const [y, m, d] = s.split('-').map(Number);
            const dow = new Date(Date.UTC(y, m - 1, d)).getUTCDay();
            return addDaysStr(s, dow === 0 ? -6 : 1 - dow);
        }
        function fmtDM(s) { const p = s.split('-'); return `${p[2]}/${p[1]}`; }
        function fmtWeekLabel(weekStart) { return `${fmtDM(weekStart)} – ${fmtDM(addDaysStr(weekStart, 6))}`; }
        const WEEKDAY_NAMES = ['Chủ nhật', 'Thứ hai', 'Thứ ba', 'Thứ tư', 'Thứ năm', 'Thứ sáu', 'Thứ bảy'];
        function fmtFullDate(s) {
            const [y, m, d] = s.split('-').map(Number);
            return `${WEEKDAY_NAMES[new Date(Date.UTC(y, m - 1, d)).getUTCDay()]}, ${fmtDM(s)}/${y}`;
        }
        // Bỏ dấu tiếng Việt để tìm kiếm "hồi sức" bằng "hoi suc"
        function normalizeVN(str) {
            return String(str || '').normalize('NFD').replace(/[̀-ͯ]/g, '')
                .replace(/đ/g, 'd').replace(/Đ/g, 'D').toLowerCase();
        }
        // Màu thanh giờ sử dụng theo % công suất (24h): < 50% xanh, 50-80% vàng, >= 80% đỏ (khớp với báo cáo hiệu suất)
        function usageColor(hours) {
            const pct = (hours / 24) * 100;
            if (pct >= 80) return '#dc2626';
            if (pct >= 50) return '#d97706';
            return '#16a34a';
        }
        function showToast(message, icon = 'success') {
            Swal.fire({ toast: true, position: 'top-end', icon, title: message, showConfirmButton: false, timer: 2600 });
        }
        let searchSeq = 0, listSeq = 0;   // đánh số yêu cầu để bỏ qua kết quả trả về chậm/cũ
        let searchTimer = null, deptSearchTimer = null;
        let lastLoadedDept = '';
        const equipmentCache = new Map(); // _id -> thiết bị đang hiển thị
        let departments = {};
        let currentFullDeptList = []; 
        let currentStatusFilter = 'all';
        let userProfile = {};
        let userChartInstance = null;
        let currentPage = 1;
        let currentDisplayedData = [];
        
        const dom = {
            loginContainer: document.getElementById('login-container'),
            mainAppContainer: document.getElementById('main-app-container'),
            loginForm: document.getElementById('login-form'),
            loginError: document.getElementById('login-error'),
            logoutBtn: document.getElementById('logout-btn'),
            departmentSelect: document.getElementById('departmentSelect'),
            departmentSearchInput: document.getElementById('departmentSearchInput'),
            currentDepartment: document.getElementById('currentDepartment'),
            equipmentTableBody: document.getElementById('equipmentTableBody'),
            addEquipmentBtn: document.getElementById('addEquipmentBtn'),
            addEquipmentModal: document.getElementById('addEquipmentModal'),
            equipmentForm: document.getElementById('equipmentForm'),
            searchInput: document.getElementById('searchInput'),
            sidebarFilters: document.querySelectorAll('#sidebar-filters a'),
            exportExcelBtn: document.getElementById('exportExcelBtn'),
            viewContainers: document.querySelectorAll('.view-container'),
            equipmentView: document.getElementById('equipment-view-container'),
            incidentsView: document.getElementById('incidents-view-container'),
            maintenanceView: document.getElementById('maintenance-view-container'),
            dashboardView: document.getElementById('dashboard-view-container'),
            profileView: document.getElementById('profile-view-container'),
            statsView: document.getElementById('stats-view-container'),
            usageReportView: document.getElementById('usage-report-view-container'),
            usersView: document.getElementById('users-view-container'),
            usersTableBody: document.getElementById('users-table-body'),
            techniciansView: document.getElementById('technicians-view-container'),
            addUserBtn: document.getElementById('addUserBtn'),
            userModal: document.getElementById('userModal'),
            userForm: document.getElementById('userForm'),
            closeUserModalBtn: document.getElementById('closeUserModalBtn'),
            cancelUserBtn: document.getElementById('cancelUserBtn'),
            maintenanceTableBody: document.getElementById('maintenance-table-body'),
            addMaintenanceBtn: document.getElementById('addMaintenanceBtn'),
            maintenanceModal: document.getElementById('maintenanceModal'),
            maintenanceForm: document.getElementById('maintenanceForm'),
            closeMaintenanceModalBtn: document.getElementById('closeMaintenanceModalBtn'),
            cancelMaintenanceBtn: document.getElementById('cancelMaintenanceBtn'),
            maintenanceEquipmentSelect: document.getElementById('maintenanceEquipmentSelect'),
            sidebarNavLinks: document.querySelectorAll('#sidebar-main a'),
            adminIncidentView: document.getElementById('admin-incident-view'),
            userIncidentView: document.getElementById('user-incident-view'),
            incidentForm: document.getElementById('incident-form'),
            incidentEquipmentSelect: document.getElementById('incident-equipment-select'),
            incidentTableBodyAdmin: document.getElementById('incident-table-body-admin'),
            incidentTableBodyUser: document.getElementById('incident-table-body-user'),
            closeModalBtn: document.getElementById('closeModalBtn'),
            cancelBtn: document.getElementById('cancelBtn'),
            notificationBellContainer: document.getElementById('notificationBellContainer'),
            notificationBadge: document.getElementById('notificationBadge'),
            notificationDropdown: document.getElementById('notificationDropdown'),
            notificationList: document.getElementById('notificationList'),
            reportsView: document.getElementById('reports-view-container'),
            reportStartDate: document.getElementById('reportStartDate'),
            reportEndDate: document.getElementById('reportEndDate'),
            viewReportBtn: document.getElementById('viewReportBtn'),
            reportResults: document.getElementById('report-results'),
            usageLogModal: document.getElementById('usageLogModal'),
            usageLogForm: document.getElementById('usageLogForm'),
            closeUsageLogModalBtn: document.getElementById('closeUsageLogModalBtn'),
            userDashboardView: document.getElementById('user-dashboard-view-container'),
            userReportIncidentBtn: document.getElementById('userReportIncidentBtn'),
            bulkLogExceptBtn: document.getElementById('bulkLogExceptBtn'),
            bulkLogExceptionModal: document.getElementById('bulkLogExceptionModal'),
            closeBulkLogExceptionModalBtn: document.getElementById('closeBulkLogExceptionModalBtn'),
            cancelBulkLogExceptionBtn: document.getElementById('cancelBulkLogExceptionBtn'),
            confirmBulkLogExceptionBtn: document.getElementById('confirmBulkLogExceptionBtn'),
            exceptionListContainer: document.getElementById('exception-list-container'),
            sidebarToggleBtn: document.getElementById('sidebarToggleBtn'),
            sidebarOverlay: document.getElementById('sidebarOverlay'),
            sidebarMain: document.getElementById('sidebar-main') ? document.getElementById('sidebar-main').closest('.sidebar') : document.querySelector('.sidebar'),
        };
        
        const saveToken = (token) => localStorage.setItem('authToken', token);
        const getToken = () => localStorage.getItem('authToken');
        const removeToken = () => { localStorage.removeItem('authToken'); localStorage.removeItem('userProfile'); };

        const saveUserProfile = (token) => {
            try {
                const payload = JSON.parse(atob(token.split('.')[1]));
                userProfile = { role: payload.role, departmentKey: payload.departmentKey, username: payload.username };
                localStorage.setItem('userProfile', JSON.stringify(userProfile));
            } catch (e) { console.error("Could not decode token", e); logout(); }
        };
        const getUserProfile = () => JSON.parse(localStorage.getItem('userProfile')) || {};

        function logout() { removeToken(); window.location.reload(); }
        function showLoginView() { dom.loginContainer.style.display = 'flex'; dom.mainAppContainer.style.display = 'none'; }
        
        function showMainAppView() {
    dom.loginContainer.style.display = 'none';
    dom.mainAppContainer.style.display = 'block';
    dom.logoutBtn.innerHTML = `<i class="fas fa-sign-out-alt"></i> ${userProfile.username} (Đăng xuất)`;

    if (userProfile.role === 'admin') {
            const sidebar = document.getElementById('sidebar-main');
            // Menu Quản lý Users (Khoa phòng)
            if (!document.querySelector('a[data-view="users"]')) {
                const userLi = document.createElement('li');
                userLi.innerHTML = `<a data-view="users"><i class="fas fa-hospital-user"></i> Quản lý Khoa/Phòng</a>`;
                sidebar.appendChild(userLi);
            }
            // Menu Quản lý Kỹ sư (MỚI)
            if (!document.querySelector('a[data-view="technicians"]')) {
                const techLi = document.createElement('li');
                techLi.innerHTML = `<a data-view="technicians"><i class="fas fa-user-shield"></i> Quản lý Kỹ sư</a>`;
                sidebar.appendChild(techLi);
            }
            // Menu Báo cáo
            if (!document.querySelector('a[data-view="reports"]')) {
                const reportLi = document.createElement('li');
                reportLi.innerHTML = `<a data-view="reports"><i class="fas fa-chart-pie"></i> Báo cáo</a>`;
                sidebar.appendChild(reportLi);
            }
            
            // Re-attach events
            dom.sidebarNavLinks = document.querySelectorAll('#sidebar-main a');
            dom.sidebarNavLinks.forEach(link => {
                link.removeEventListener('click', handleNavLinkClick);
                link.addEventListener('click', handleNavLinkClick);
            });
            dom.notificationBellContainer.style.display = 'flex';
            fetchNotifications();
            setInterval(fetchNotifications, 60000); 
        } else if (userProfile.role === 'technician') {
            // Logic cho Kỹ sư: Ẩn các menu không cần thiết nếu muốn
            // Hiện tại cứ để nguyên, chỉ cần xử lý hiển thị dữ liệu
        }
}
        
        function handleNavLinkClick(e) {
    e.preventDefault();
    let viewName = e.currentTarget.dataset.view; // Lấy view_name từ link

    // Logic điều hướng thông minh:
    // Nếu link là "dashboard" VÀ vai trò người dùng là "user" -> đổi hướng sang "userDashboard"
    if (viewName === 'dashboard' && userProfile.role === 'user') {
        viewName = 'userDashboard';
    }

    if (viewName) switchView(viewName);

    // Trên di động/tablet, đóng ngăn kéo sidebar sau khi chọn mục
    if (window.innerWidth <= 992 && typeof closeMobileSidebar === 'function') {
        closeMobileSidebar();
    }
}

        async function fetchWithAuth(url, options = {}) {
            progressStart();
            try { return await fetchWithAuthInner(url, options); } finally { progressDone(); }
        }
        async function fetchWithAuthInner(url, options = {}) {
            const token = getToken();
            const headers = { 'Content-Type': 'application/json', ...options.headers };
            if (token) { headers['Authorization'] = `Bearer ${token}`; }
            const response = await fetch(url, { ...options, headers });
            if (response.status === 401) {
    logout();
    throw new Error('Phiên đăng nhập đã hết hạn.');
}

// Nếu lỗi 403 (Không có quyền), ta kiểm tra xem có phải đang gọi API 'usage' không
// Nếu đúng là đang update usage thì KHÔNG đăng xuất, chỉ báo lỗi thôi.
if (response.status === 403) {
    if (url.includes('/usage/')) {
        // Không logout, cho phép code bên dưới ném lỗi ra để hiện SweetAlert
        const err = await response.json();
        throw new Error(err.message || 'Bạn không có quyền thực hiện (Lỗi 403)');
    } else {
        // Các trường hợp khác thì vẫn logout để bảo mật
        logout();
        throw new Error('Bạn không có quyền truy cập.');
    }
}
            return response;
        }
        
        const handleApiError = (error, context = 'Thao tác') => {
            console.error(`${context} thất bại:`, error);
            Swal.fire({
                icon: 'error',
                title: `${context} thất bại`,
                text: `Lỗi: ${error.message}`,
            });
        };
        
        async function loadInitialData() {
            try {
                const response = await fetchWithAuth(`${API_BASE_URL}/api/departments`);
                if (!response.ok) throw new Error('Không thể tải danh sách khoa');
                departments = await response.json();
                await loadEquipmentCategories();
                applyRoleVisibility();
                populateDepartmentDropdown();
                let firstDeptKey = (userProfile.role === 'user') ? userProfile.departmentKey : Object.keys(departments)[0];
                if (firstDeptKey) {
                    dom.departmentSelect.value = firstDeptKey;
                    await fetchAndDisplayEquipment(firstDeptKey, 1);
                }
            } catch (error) { handleApiError(error, 'Tải dữ liệu ban đầu'); throw error; }
        }
        
        function populateDepartmentDropdown(filter = '') {
            const currentVal = dom.departmentSelect.value;
            dom.departmentSelect.innerHTML = '';
            for (const key in departments) {
                if (normalizeVN(departments[key]).includes(normalizeVN(filter))) {
                    const option = document.createElement('option');
                    option.value = key;
                    option.textContent = departments[key];
                    dom.departmentSelect.appendChild(option);
                }
            }
            if ([...dom.departmentSelect.options].some(opt => opt.value === currentVal)) {
                dom.departmentSelect.value = currentVal;
            }
            const isUser = userProfile.role === 'user';
            dom.departmentSelect.disabled = isUser;
            dom.departmentSearchInput.disabled = isUser;
            dom.departmentSearchInput.style.opacity = isUser ? 0.6 : 1;
        }

        async function fetchAndDisplayEquipment(deptKey, page = 1, silent = false) {
            currentPage = page;
            if (!deptKey) {
                dom.equipmentTableBody.innerHTML = `<tr><td colspan="8" style="text-align:center; padding: 30px;">Vui lòng chọn một khoa.</td></tr>`;
                document.getElementById('pagination-controls').innerHTML = '';
                return;
            }
            const mySeq = ++listSeq;
            if (!silent) dom.currentDepartment.textContent = `Đang tải...`;
            try {
                let url = `${API_BASE_URL}/api/equipment/${encodeURIComponent(deptKey)}?page=${page}&limit=10&status=${currentStatusFilter}`;
                const response = await fetchWithAuth(url);
                if (!response.ok) throw new Error(`Không thể tải dữ liệu`);
                
                const data = await response.json();
                // Bỏ qua nếu đã có yêu cầu mới hơn, hoặc người dùng đang gõ tìm kiếm (kết quả tìm kiếm ưu tiên)
                if (mySeq !== listSeq || currentSearchTerm()) return;
                // Sau khi ghi bù, danh sách lọc có thể ngắn lại: lùi về trang cuối còn dữ liệu
                if (data.equipments.length === 0 && page > 1 && data.totalPages >= 1) {
                    return fetchAndDisplayEquipment(deptKey, data.totalPages, silent);
                }
                lastLoadedDept = deptKey;
                currentFullDeptList = data.equipments;
                
                updateEquipmentTable(currentFullDeptList); 
                updateDepartmentTitle(deptKey);
                updateStats(data.stats);
                renderPaginationControls(data.totalPages, data.currentPage);
            } catch (error) {
                if (mySeq !== listSeq) return;
                handleApiError(error, `Tải dữ liệu cho khoa ${departments[deptKey] || deptKey}`);
                document.getElementById('pagination-controls').innerHTML = '';
            }
        }
        
        function updateEquipmentTable(list, isGlobalSearch = false) {
    const LOCKED_TEXT = 'Thiết bị đang ngừng hoạt động nên tạm thời không ghi nhận được. Khi Admin chuyển về “Hoạt động” thì ghi được.';
    currentDisplayedData = list;
    equipmentCache.clear();
    list.forEach(item => equipmentCache.set(String(item._id), item));
    dom.equipmentTableBody.innerHTML = '';
    document.getElementById('departmentColumnHeader').style.display = isGlobalSearch ? '' : 'none';
    const colspan = isGlobalSearch ? 8 : 7;
    if (list.length === 0) {
        dom.equipmentTableBody.innerHTML = `<tr><td colspan="${colspan}" style="text-align:center; padding: 30px;">Không có thiết bị nào phù hợp.</td></tr>`;
        return;
    }
    list.forEach(item => {
        const row = document.createElement('tr');
        const itemDept = item.department || dom.departmentSelect.value;
        const sName = escapeHtml(item.name), sSerial = escapeHtml(item.serial), sDept = escapeHtml(itemDept), sId = escapeHtml(item._id);
        row.className = `status-${escapeHtml(item.status)}`;
        let actionButtons = '';
        let missingPills = '';

        // Phân quyền hiển thị nút bấm
        if (userProfile.role === 'admin') {
            actionButtons = `
                <button class="action-button view-btn" data-serial="${sSerial}" style="background-color: var(--success-color); padding: 6px 10px; font-size: 14px;"><i class="fas fa-eye"></i></button>
                <button class="edit-btn" data-serial="${sSerial}"><i class="fas fa-edit"></i></button>
                <button class="delete-btn" data-serial="${sSerial}" data-dept="${sDept}"><i class="fas fa-trash"></i></button>
            `;
        } else { // Nếu là user thì hiển thị các nút tương ứng
            const locked = !!item.locked; // thiết bị đang "Ngừng hoạt động" -> Khoa tạm thời không ghi được
            const missingWeekCount = (item.needsLog ? 1 : 0) + (item.missingWeeks || []).length;
            const missingDayCount = item.missingDayCount || 0;
            let warningIcon = '';
            if (missingWeekCount > 0) {
                warningIcon = `<i class="fas fa-exclamation-circle log-warn-dot" title="Còn thiếu nhật ký — bấm để ghi hoặc ghi bù"></i>`;
            }

            actionButtons = `
                <button class="action-button report-issue-btn" data-serial="${sSerial}" style="background-color: var(--danger-color); padding: 6px 10px; font-size: 14px;"><i class="fas fa-triangle-exclamation"></i> Báo hỏng</button>
                ${locked
                    ? `<button class="action-button log-usage-btn is-locked" disabled title="${LOCKED_TEXT}" style="padding: 6px 10px; font-size: 14px;"><i class="fas fa-lock"></i> Ghi Nhật ký</button>`
                    : `<button class="action-button log-usage-btn" data-id="${sId}" data-name="${sName}" style="background-color: var(--info-color); padding: 6px 10px; font-size: 14px;">${warningIcon}<i class="far fa-file-alt"></i> Ghi Nhật ký</button>`}
            `;
            if (locked) {
                missingPills = `<div class="locked-note" title="${LOCKED_TEXT}"><i class="fas fa-lock"></i> Đang ngừng hoạt động — tạm khóa ghi nhận</div>`;
            }

            // Nhãn nổi bật để Khoa thấy ngay thiết bị nào đang thiếu dữ liệu và bấm vào để ghi bù
            if (!locked && missingDayCount > 0) {
                missingPills += `<button type="button" class="missing-pill daily" data-id="${sId}" data-name="${sName}" title="Bấm để ghi bù giờ sử dụng các ngày còn thiếu"><i class="fas fa-clock"></i> Thiếu ${missingDayCount} ngày giờ sử dụng</button>`;
            }
            if (!locked && missingWeekCount > 0) {
                missingPills += `<button type="button" class="missing-pill weekly" data-id="${sId}" data-name="${sName}" title="Bấm để ghi hoặc ghi bù nhật ký tuần"><i class="fas fa-file-pen"></i> Thiếu nhật ký ${missingWeekCount} tuần</button>`;
            }
        }

        // Tính toán màu sắc và độ dài thanh giờ sử dụng
        const usage = item.dailyUsage || 0;
        const percentage = Math.min((usage / 24) * 100, 100);
        const hpColor = usageColor(usage);

        // HTML cho thanh HP
        const hpBarHtml = (userProfile.role === 'user' && item.locked) ? `
            <div class="hp-bar-container locked" title="${LOCKED_TEXT}">
                <div class="hp-bar-text"><i class="fas fa-lock"></i> Tạm khóa</div>
            </div>` : `
            <div class="hp-bar-container hp-trigger" data-id="${sId}" data-current="${usage}" data-name="${sName}" title="Giờ sử dụng hôm nay. Bấm để cập nhật hoặc ghi bù các ngày trước">
                <div class="hp-bar-fill" style="width: ${percentage}%; background-color: ${hpColor};"></div>
                <div class="hp-bar-text">${usage}h / 24h</div>
            </div>
        `;

        row.innerHTML = `
            <td><img src="${escapeHtml(item.image || 'https://via.placeholder.com/60x60?text=N/A')}" class="equipment-image" alt="${sName}"></td>
            <td>${sName}${categoryTag(item.categoryKey)}</td>
            <td>${sSerial}</td> 
            ${isGlobalSearch ? `<td>${escapeHtml(departments[itemDept] || 'N/A')}</td>` : ''} 
            <td>${escapeHtml(item.manufacturer || 'N/A')}</td>
            <td>${escapeHtml(item.year || 'N/A')}</td>
            <td>
                <span class="status ${escapeHtml(item.status)}">${{active: 'Hoạt động', maintenance: 'Bảo trì', inactive: 'Ngừng HĐ'}[item.status] || 'Không rõ'}</span>
            </td>
            <td class="action-btn-group" style="vertical-align: middle;">
                <div style="margin-bottom: 5px;">${actionButtons}</div>
                ${hpBarHtml}
                ${missingPills ? `<div class="missing-pills">${missingPills}</div>` : ''}</td>
        `;
        dom.equipmentTableBody.appendChild(row);
    });
}
        
        function updateStats(stats = {}) {
            const totalInDept = (stats.active || 0) + (stats.maintenance || 0) + (stats.inactive || 0);
            document.getElementById('totalEquipment').textContent = totalInDept;
            document.getElementById('activeEquipment').textContent = stats.active || 0;
            document.getElementById('maintenanceEquipment').textContent = stats.maintenance || 0;
            document.getElementById('inactiveEquipment').textContent = stats.inactive || 0;
        }

        function renderPaginationControls(totalPages, currentPage) {
            const paginationContainer = document.getElementById('pagination-controls');
            paginationContainer.innerHTML = '';
            if (totalPages <= 1) return;
            for (let i = 1; i <= totalPages; i++) {
            const button = document.createElement('button');
            button.textContent = i;
            if (i === currentPage) button.classList.add('active');
            button.addEventListener('click', () => {
                // Không gán trực tiếp i, mà gọi lại hàm fetchAndDisplayEquipment
                // Hàm này sẽ tự động cập nhật currentPage cho chúng ta
            fetchAndDisplayEquipment(dom.departmentSelect.value, i);
            });
            paginationContainer.appendChild(button);
        }
        }
        
        function updateDepartmentTitle(deptKey) {
            dom.currentDepartment.textContent = departments[deptKey];
        }

        function currentSearchTerm() { return dom.searchInput.value.trim(); }

        // Tính lại 4 thẻ thống kê từ danh sách kết quả tìm kiếm (trước đây bị reset về 0)
        function updateStatsFromList(list) {
            const stats = { active: 0, maintenance: 0, inactive: 0 };
            list.forEach(i => { if (stats[i.status] !== undefined) stats[i.status]++; });
            updateStats(stats);
        }

        // Tìm kiếm: không phân biệt dấu/hoa thường, nhiều từ khóa; kết hợp với bộ lọc trạng thái ở thanh bên.
        async function runSearch(term) {
            const mySeq = ++searchSeq;
            const isGlobalSearch = userProfile.role !== 'user' && document.getElementById('globalSearchCheckbox').checked;
            document.getElementById('pagination-controls').innerHTML = '';

            let searchUrl = `${API_BASE_URL}/api/search?q=${encodeURIComponent(term)}`;
            if (!isGlobalSearch) {
                const deptKey = dom.departmentSelect.value;
                if (deptKey) searchUrl += `&dept=${encodeURIComponent(deptKey)}`;
            }
            if (currentStatusFilter && currentStatusFilter !== 'all') searchUrl += `&status=${encodeURIComponent(currentStatusFilter)}`;

            dom.currentDepartment.textContent = `Đang tìm "${term}"...`;
            try {
                const response = await fetchWithAuth(searchUrl);
                const data = await response.json().catch(() => null);
                if (mySeq !== searchSeq) return; // đã có lần tìm mới hơn -> bỏ kết quả cũ, tránh hiển thị sai
                if (!response.ok) throw new Error((data && data.message) || 'Không thể tìm kiếm.');

                let results = Array.isArray(data) ? data : [];
                updateEquipmentTable(results, isGlobalSearch);
                updateStatsFromList(results);
                dom.currentDepartment.textContent = `Kết quả cho "${term}" — ${results.length} thiết bị${isGlobalSearch ? ' (toàn bộ các khoa)' : ''}`;
            } catch (error) {
                if (mySeq !== searchSeq) return;
                handleApiError(error, 'Tìm kiếm');
            }
        }

        // Tải lại đúng "chế độ" đang xem: kết quả tìm kiếm nếu đang có từ khóa, ngược lại là danh sách khoa
        function refreshEquipmentList(page = currentPage || 1, silent = false) {
            const term = currentSearchTerm();
            if (term) return runSearch(term);
            return fetchAndDisplayEquipment(dom.departmentSelect.value, page, silent);
        }

        dom.departmentSelect.addEventListener('change', () => {
            dom.searchInput.value = '';
            searchSeq++;
            currentStatusFilter = 'all';
            setActiveSidebarFilter('all');
            fetchAndDisplayEquipment(dom.departmentSelect.value, 1);
        });
        
        dom.departmentSearchInput.addEventListener('input', (e) => {
            populateDepartmentDropdown(e.target.value);
            // Chờ người dùng gõ xong một nhịp rồi mới tải dữ liệu, tránh gọi server sau mỗi phím
            clearTimeout(deptSearchTimer);
            deptSearchTimer = setTimeout(() => {
                const options = [...dom.departmentSelect.options];
                if (options.length === 0) {
                    listSeq++;
                    dom.equipmentTableBody.innerHTML = `<tr><td colspan="8" style="text-align:center; padding: 30px;">Không tìm thấy khoa phù hợp.</td></tr>`;
                    dom.currentDepartment.textContent = "Không tìm thấy khoa";
                    return;
                }
                // Khoa đang xem vẫn nằm trong kết quả lọc -> giữ nguyên, không tải lại
                if (options.some(o => o.value === lastLoadedDept)) {
                    dom.departmentSelect.value = lastLoadedDept;
                    return;
                }
                dom.departmentSelect.value = options[0].value;
                dom.departmentSelect.dispatchEvent(new Event('change'));
            }, 250);
        });
        
        dom.searchInput.addEventListener('input', () => {
            clearTimeout(searchTimer);
            const term = currentSearchTerm();
            if (!term) { // Xóa hết chữ: quay về danh sách của khoa
                searchSeq++;
                fetchAndDisplayEquipment(dom.departmentSelect.value, 1);
                return;
            }
            searchTimer = setTimeout(() => runSearch(term), 300);
        });

        dom.sidebarFilters.forEach(link => {
            link.addEventListener('click', (e) => {
                e.preventDefault();
                // Giữ nguyên từ khóa đang tìm: bộ lọc trạng thái nay kết hợp được với tìm kiếm
                currentStatusFilter = e.currentTarget.dataset.filter;
                setActiveSidebarFilter(currentStatusFilter);
                refreshEquipmentList(1);
                if (window.innerWidth <= 992) { closeMobileSidebar(); }
            });
        });

        // ========================================================
        // SIDEBAR DI ĐỘNG: mở/đóng ngăn kéo bằng nút hamburger (MỚI)
        // Không thay đổi logic điều hướng hiện có, chỉ thêm hiệu ứng ẩn/hiện.
        // ========================================================
        function openMobileSidebar() {
            if (dom.sidebarMain) dom.sidebarMain.classList.add('open');
            if (dom.sidebarOverlay) dom.sidebarOverlay.classList.add('show');
        }
        function closeMobileSidebar() {
            if (dom.sidebarMain) dom.sidebarMain.classList.remove('open');
            if (dom.sidebarOverlay) dom.sidebarOverlay.classList.remove('show');
        }
        if (dom.sidebarToggleBtn) {
            dom.sidebarToggleBtn.addEventListener('click', () => {
                if (dom.sidebarMain && dom.sidebarMain.classList.contains('open')) {
                    closeMobileSidebar();
                } else {
                    openMobileSidebar();
                }
            });
        }
        if (dom.sidebarOverlay) {
            dom.sidebarOverlay.addEventListener('click', closeMobileSidebar);
        }

        function setActiveSidebarFilter(activeFilter) {
            dom.sidebarFilters.forEach(link => {
                link.classList.remove('active');
                if(link.dataset.filter === activeFilter) link.classList.add('active');
            });
        }
        
        dom.equipmentForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const editSerial = document.getElementById('edit-serial').value;
            const isEditing = !!editSerial;
            const serialNumber = document.getElementById('serialNumber').value.trim();
            if (!serialNumber) { 
                Swal.fire('Lỗi', 'Số serial là bắt buộc.', 'error');
                return; 
            }
            const payload = {
                name: document.getElementById('equipmentName').value, serial: serialNumber, manufacturer: document.getElementById('manufacturer').value,
                accessories: document.getElementById('accessories').value, year: document.getElementById('purchaseDate').value,
                status: document.getElementById('status').value, description: document.getElementById('description').value,
                category: document.getElementById('equipmentCategory').value,
            };
            // Chỉ gửi ảnh khi có ảnh thật (tránh xóa mất ảnh cũ khi sửa thiết bị mà không đổi ảnh)
            const previewSrc = document.getElementById('imagePreview').getAttribute('src') || '';
            if (previewSrc.startsWith('data:image') || /^https?:\/\//i.test(previewSrc)) payload.image = previewSrc;
            let url, method, targetDeptKey;
            if (isEditing) {
                const response = await fetchWithAuth(`${API_BASE_URL}/api/equipment/item/${encodeURIComponent(editSerial)}`);
                if (!response.ok) { 
                    handleApiError({ message: 'Không tìm thấy thiết bị gốc để cập nhật.'}, 'Cập nhật');
                    return; 
                }
                const originalItem = await response.json();
                targetDeptKey = originalItem.department;
                url = `${API_BASE_URL}/api/equipment/${targetDeptKey}/${encodeURIComponent(editSerial)}`;
                method = 'PUT';
            } else {
                targetDeptKey = dom.departmentSelect.value;
                if (!targetDeptKey) { 
                    Swal.fire('Lỗi', 'Vui lòng chọn một khoa trước khi thêm.', 'warning');
                    return; 
                }
                payload.department = targetDeptKey;
                url = `${API_BASE_URL}/api/equipment/${targetDeptKey}`;
                method = 'POST';
            }
            try {
                const response = await fetchWithAuth(url, { method: method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
                if (!response.ok) { const errorData = await response.json(); throw new Error(errorData.message || 'Thao tác thất bại.'); }
                Swal.fire({ position: 'top-end', icon: 'success', title: 'Thao tác thành công!', showConfirmButton: false, timer: 1500 });
                closeModal();
                await refreshEquipmentList(currentPage);
            } catch (error) {
                handleApiError(error, isEditing ? 'Cập nhật' : 'Thêm mới');
            }
        });

        dom.equipmentTableBody.addEventListener('click', async (e) => {
            const hpTarget = e.target.closest('.hp-trigger');
    if (hpTarget) {
        // Mở lịch giờ sử dụng: cập nhật hôm nay hoặc ghi bù các ngày đã quên
        openDailyUsageModal(hpTarget.dataset.id, hpTarget.dataset.name);
        return; // Dừng xử lý tiếp để không kích hoạt nhầm các nút khác
    }
    const pill = e.target.closest('.missing-pill');
    if (pill) {
        if (pill.classList.contains('daily')) openDailyUsageModal(pill.dataset.id, pill.dataset.name);
        else openUsageLogModal(equipmentCache.get(pill.dataset.id) || null);
        return;
    }
    const target = e.target.closest('button, img');
    if (!target) return;

    // Logic cho việc nhấn vào ảnh để phóng to
    if (target.classList.contains('equipment-image')) {
        const modal = document.getElementById('image-zoom-modal');
        const modalImg = document.getElementById('zoomed-image');
        const captionText = document.getElementById('zoom-caption');
        const closeSpan = document.getElementById('close-zoom-modal');

        modal.style.display = "flex";
        modalImg.src = target.src;
        captionText.innerHTML = target.alt;

        closeSpan.onclick = function() { 
            modal.style.display = "none";
        }
        modal.onclick = function(event) {
            if (event.target === modal) {
                 modal.style.display = "none";
            }
        }
        return; // Dừng lại sau khi xử lý ảnh
    }

    // Logic cho các nút của Admin
    if (target.classList.contains('view-btn')) {
        const serial = target.dataset.serial;
        switchView('profile', encodeURIComponent(serial));
    } 
    else if (target.classList.contains('edit-btn')) {
        const serial = target.dataset.serial;
        try {
            const response = await fetchWithAuth(`${API_BASE_URL}/api/equipment/item/${encodeURIComponent(serial)}`);
            if (!response.ok) throw new Error("Không tìm thấy thông tin thiết bị để sửa.");
            const itemData = await response.json();
            if (itemData) openModal('edit', itemData);
        } catch(error) { handleApiError(error, 'Lấy thông tin sửa'); }
    } 
    else if (target.classList.contains('delete-btn')) {
        const serial = target.dataset.serial;
        const deptKey = target.dataset.dept;
        if (!deptKey) return;
        
        Swal.fire({
            title: 'Bạn chắc chắn không?',
            text: `Bạn sẽ không thể hoàn tác hành động xóa thiết bị có serial "${serial}"!`,
            icon: 'warning',
            showCancelButton: true,
            confirmButtonColor: '#d33',
            cancelButtonColor: '#3085d6',
            confirmButtonText: 'Vâng, xóa nó!',
            cancelButtonText: 'Hủy bỏ'
        }).then(async (result) => {
            if (result.isConfirmed) {
                try {
                    const response = await fetchWithAuth(`${API_BASE_URL}/api/equipment/${deptKey}/${encodeURIComponent(serial)}`, { method: 'DELETE' });
                    if (!response.ok) { const err = await response.json(); throw new Error(err.message); }
                    Swal.fire('Đã xóa!', 'Thiết bị đã được xóa thành công.', 'success');
                    await refreshEquipmentList(currentPage); 
                } catch (error) { 
                    handleApiError(error, 'Xóa thiết bị'); 
                }
            }
        });
    }

    // Logic cho các nút của User
    else if (target.classList.contains('log-usage-btn')) {
        const equipmentId = target.dataset.id;
        openUsageLogModal(equipmentCache.get(equipmentId) || { _id: equipmentId, name: target.dataset.name });
    }
    // SỬA LẠI LOGIC CHO NÚT BÁO HỎNG
    else if (target.classList.contains('report-issue-btn')) {
        const serial = target.dataset.serial;
        // Gọi switchView và truyền trực tiếp serial, không cần setTimeout
        switchView('incidents', serial);
    }
});
        
        dom.exportExcelBtn.addEventListener('click', async () => {
    const searchTerm = dom.searchInput.value.trim();
    let dataToProcess = [];
    let reportTitle = "";

    // Quyết định dữ liệu nào sẽ được xuất
    if (searchTerm) { // Nếu người dùng đang tìm kiếm
        if (currentDisplayedData.length === 0) {
            Swal.fire('Thông báo', 'Không có dữ liệu tìm kiếm để xuất.', 'info');
            return;
        }
        dataToProcess = currentDisplayedData;
        reportTitle = `Ket-qua-tim-kiem_${searchTerm.replace(/\s/g, '_')}`;
    } else { // Nếu người dùng đang xem danh sách khoa
        const selectedDepartmentKey = dom.departmentSelect.value;
        if (!selectedDepartmentKey) {
            Swal.fire('Thông báo', 'Vui lòng chọn khoa để xuất file.', 'info');
            return;
        }
        const departmentName = departments[selectedDepartmentKey] || 'UnknownDept';
        reportTitle = `DS-Thiet-bi_${departmentName.replace(/[^\w]/g, '')}`;

        Swal.fire({
            title: `Đang tổng hợp dữ liệu cho khoa ${departmentName}...`,
            allowOutsideClick: false,
            didOpen: () => { Swal.showLoading() }
        });
        
        try {
            // Lấy TẤT CẢ thiết bị của khoa, không phân trang
            const response = await fetchWithAuth(`${API_BASE_URL}/api/equipment/${selectedDepartmentKey}?limit=10000`);
            if (!response.ok) throw new Error('Không thể tải toàn bộ danh sách thiết bị.');
            const data = await response.json();
            dataToProcess = data.equipments;
            Swal.close();
        } catch (error) {
            handleApiError(error, "Xuất file Excel");
            return;
        }
    }

    if (dataToProcess.length === 0) {
        Swal.fire('Thông báo', 'Không có dữ liệu để xuất.', 'info');
        return;
    }

    // Xử lý và tạo file Excel
    try {
        const statusMap = { active: 'Hoạt động', maintenance: 'Bảo trì', inactive: 'Ngừng hoạt động' };
        const dataToExport = dataToProcess.map(item => ({
            'Tên Thiết Bị': item.name,
            'Số Serial': item.serial,
            'Hãng Sản Xuất': item.manufacturer,
            'Khoa/Phòng': departments[item.department] || 'N/A',
            'Nhóm thiết bị': categoryLabel(item.categoryKey),
            'Năm Sử Dụng': item.year,
            'Tình Trạng': statusMap[item.status] || 'Không rõ',
            'Phụ Kiện': item.accessories || '',
            'Mô Tả': item.description || ''
        }));

        const worksheet = XLSX.utils.json_to_sheet(dataToExport);
        const workbook = XLSX.utils.book_new();
        XLSX.utils.book_append_sheet(workbook, worksheet, 'Danh sách thiết bị');
        
        const headers = Object.keys(dataToExport[0]);
        // DÒNG ĐÚNG ĐỂ TÍNH ĐỘ RỘNG CỘT
        const colWidths = headers.map(header => ({ wch: Math.max(header.length, ...dataToExport.map(row => (row[header] || '').toString().length)) + 2 }));
        worksheet["!cols"] = colWidths;
        
        const fileName = `${reportTitle}_${new Date().toLocaleDateString('vi-VN').replace(/\//g, '-')}.xlsx`;
        XLSX.writeFile(workbook, fileName);
    } catch (error) {
        handleApiError(error, "Xử lý file Excel");
    }
});

        function openModal(mode = 'add', itemData = null) {
            dom.equipmentForm.reset();
            document.getElementById('imagePreview').src = "#";
            document.getElementById('imagePreview').style.display = 'none';
            document.getElementById('serialNumber').readOnly = false;
            document.getElementById('edit-serial').value = '';
            if (mode === 'edit' && itemData) {
                document.getElementById('modalTitle').textContent = 'Chỉnh Sửa Thiết Bị';
                document.getElementById('edit-serial').value = itemData.serial;
                document.getElementById('equipmentName').value = itemData.name;
                document.getElementById('serialNumber').value = itemData.serial;
                document.getElementById('manufacturer').value = itemData.manufacturer;
                document.getElementById('accessories').value = itemData.accessories;
                document.getElementById('purchaseDate').value = itemData.year;
                document.getElementById('status').value = itemData.status;
                document.getElementById('description').value = itemData.description;
                document.getElementById('equipmentCategory').value = itemData.category || '';
                if (itemData.image) { document.getElementById('imagePreview').src = itemData.image; document.getElementById('imagePreview').style.display = 'block'; }
            } else {
                document.getElementById('modalTitle').textContent = 'Thêm Thiết Bị Mới';
            }
            dom.addEquipmentModal.style.display = 'flex';
        }
        function closeModal() { dom.addEquipmentModal.style.display = 'none'; }
        dom.addEquipmentBtn.addEventListener('click', () => openModal('add'));
        dom.closeModalBtn.addEventListener('click', closeModal);
        dom.cancelBtn.addEventListener('click', closeModal);
        window.addEventListener('click', (e) => { if (e.target === dom.addEquipmentModal) closeModal(); });
        document.getElementById('imageUpload').addEventListener('click', () => document.getElementById('imageInput').click());
        document.getElementById('imageInput').addEventListener('change', function() {
            if (this.files && this.files[0]) {
                const reader = new FileReader();
                reader.onload = (e) => { document.getElementById('imagePreview').src = e.target.result; document.getElementById('imagePreview').style.display = 'block'; };
                reader.readAsDataURL(this.files[0]);
            }
        });

        dom.sidebarNavLinks.forEach(link => {
            link.addEventListener('click', handleNavLinkClick);
        });

        // Đổi trang NGAY (không hiệu ứng). Trả về Promise tải dữ liệu của trang (nếu có).
        // Hàm switchView(...) có hiệu ứng nằm ở cuối file.
        function switchViewNow(viewName, param = null) {
    let loading = null;
    dom.sidebarNavLinks.forEach(link => {
        const linkView = link.dataset.view;
        let isActive = linkView === viewName;
        if (viewName === 'profile' && linkView === 'equipment') {
            isActive = true;
        }
        link.classList.toggle('active', isActive);
    });

    dom.viewContainers.forEach(container => container.style.display = 'none');
    
    if (viewName !== 'equipment' && viewName !== 'profile') {
        dom.sidebarFilters.forEach(f => f.classList.remove('active'));
    } else {
        setActiveSidebarFilter(currentStatusFilter);
    }

    const viewToShow = dom[viewName + 'View'];
    if (viewToShow) {
        viewToShow.style.display = 'block';
        document.getElementById('equipment-filters').style.display = (viewName === 'equipment' || viewName === 'profile') ? 'block' : 'none';
        
        if (viewName === 'dashboard') loading = renderDashboardView();
        if (viewName === 'incidents') loading = renderIncidentView(param); // Truyền param (serial) vào đây
        if (viewName === 'maintenance') loading = renderMaintenanceView();
        if (viewName === 'profile') loading = renderProfileView(param);
        if (viewName === 'users') loading = renderUsersView();
        if (viewName === 'reports') loading = renderReportsView();
        if (viewName === 'userDashboard') loading = renderUserDashboard();
        if (viewName === 'technicians') loading = renderTechniciansView();
        if (viewName === 'stats') loading = renderStatsView();
        if (viewName === 'usageReport') loading = renderUsageReportView();
    }
    return loading;
}
        
        async function renderIncidentView(serialToSelect = null) {
    try {
        const response = await fetchWithAuth(`${API_BASE_URL}/api/incidents`);
        if (!response.ok) throw new Error("Không thể tải danh sách sự cố");
        const incidents = await response.json();

        if (userProfile.role === 'admin') {
            dom.adminIncidentView.style.display = 'block';
            dom.userIncidentView.style.display = 'none';
            renderIncidentTableAdmin(incidents);
        } else if (userProfile.role === 'technician') {
            // Kỹ sư dùng chung view Admin nhưng data khác
            dom.adminIncidentView.style.display = 'block';
            dom.userIncidentView.style.display = 'none';
            renderIncidentTableTechnician(incidents);
        } else {
            dom.adminIncidentView.style.display = 'none';
            dom.userIncidentView.style.display = 'block';
            await populateIncidentFormEquipmentSelect(serialToSelect); // Truyền serial xuống đây
            renderIncidentTableUser(incidents);
            
            const userDeptName = departments[userProfile.departmentKey];
            document.getElementById('incident-department').value = userDeptName;
            const today = new Date();
            document.getElementById('incident-date').value = today.toLocaleDateString('vi-VN');
        }
    } catch (error) {
        handleApiError(error, "Tải dữ liệu sự cố");
    }
}
        
        async function populateIncidentFormEquipmentSelect(serialToSelect = null) {
    try {
        const response = await fetchWithAuth(`${API_BASE_URL}/api/equipment/${userProfile.departmentKey}?limit=1000`);
        const data = await response.json();
        const equipmentList = data.equipments;

        dom.incidentEquipmentSelect.innerHTML = '<option value="">-- Chọn thiết bị --</option>';
        equipmentList.forEach(eq => {
            const option = document.createElement('option');
            option.value = eq.serial;
            option.textContent = `${eq.name} (Serial: ${eq.serial})`;
            dom.incidentEquipmentSelect.appendChild(option);
        });

        // Tự động chọn đúng serial nếu được truyền vào
        if (serialToSelect) {
            dom.incidentEquipmentSelect.value = serialToSelect;
        }
    } catch (error) {
        handleApiError(error, "Tải danh sách thiết bị cho form sự cố");
    }
}

        function renderIncidentTableAdmin(incidents) {
    const tableBody = dom.incidentTableBodyAdmin;
    tableBody.innerHTML = '';
    if (incidents.length === 0) {
        tableBody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding: 30px;">Chưa có báo cáo sự cố nào.</td></tr>`;
        return;
    }
    incidents.forEach(inc => {
        const row = document.createElement('tr');
        const statusMap = { new: 'Mới', in_progress: 'Đang xử lý', resolved: 'Đã giải quyết' };
        let actionButtons = '';
        const assignedInfo = inc.assignedTo ? `<br><small style="color:#007bff"><i class="fas fa-user-hard-hat"></i> ${inc.assignedTo.fullName}</small>` : '';

        // ADMIN: Nếu mới -> Hiện nút Giao việc. Nếu đang xử lý -> Hiện ai đang làm.
        // 1. Nếu là Mới HOẶC (Đang xử lý nhưng chưa ai nhận - Sự cố cũ bị kẹt)
        if (inc.status === 'new' || (inc.status === 'in_progress' && !inc.assignedTo)) {
            const btnLabel = inc.status === 'new' ? 'Giao việc' : 'Giao lại (Cứu hộ)';
            const btnColor = inc.status === 'new' ? '#6f42c1' : '#dc3545'; // Màu Tím (Mới) hoặc Đỏ (Cứu hộ)
            
            actionButtons = `<button class="btn-assign" data-id="${inc._id}" style="background-color: ${btnColor}; color: white; border: none; padding: 6px 10px; border-radius: 5px; cursor: pointer; margin-right: 5px;">
                                <i class="fas fa-tasks"></i> ${btnLabel}
                             </button>`;
        } 
        // 2. Nếu đang xử lý và ĐÃ có người nhận chuẩn chỉ
        else if (inc.status === 'in_progress') {
            actionButtons = `<span style="color: #17a2b8; font-size: 12px; font-style: italic;">Đang xử lý bởi:<br><b>${inc.assignedTo ? inc.assignedTo.fullName : 'Kỹ sư'}</b></span>`;
        } 
        // 3. Đã hoàn thành
        else if (inc.status === 'resolved') {
            actionButtons = `<button class="delete-btn incident-delete-btn" data-id="${inc._id}"><i class="fas fa-trash"></i></button>`;
        }

        row.innerHTML = `<td>${new Date(inc.createdAt).toLocaleDateString('vi-VN')}</td><td>${departments[inc.departmentKey] || 'Không rõ'}</td><td>${inc.equipmentName}</td><td>${inc.serial}</td><td>${escapeHtml(inc.problemDescription)}</td><td><span class="incident-status ${inc.status}">${statusMap[inc.status]}</span></td><td class="action-btn-group">${actionButtons}</td>`;
        tableBody.appendChild(row);
    });
}

        function renderIncidentTableUser(incidents) {
            const tableBody = dom.incidentTableBodyUser;
            tableBody.innerHTML = '';
            if (incidents.length === 0) {
                tableBody.innerHTML = `<tr><td colspan="5" style="text-align:center; padding: 30px;">Khoa của bạn chưa có báo cáo nào.</td></tr>`;
                return;
            }
            incidents.forEach(inc => {
                const row = document.createElement('tr');
                const statusMap = { new: 'Mới', in_progress: 'Đang xử lý', resolved: 'Đã giải quyết' };
                row.innerHTML = `<td>${new Date(inc.createdAt).toLocaleDateString('vi-VN')}</td><td>${inc.equipmentName}</td><td>${escapeHtml(inc.problemDescription)}</td><td><span class="incident-status ${inc.status}">${statusMap[inc.status]}</span></td><td>${inc.notes ? escapeHtml(inc.notes) : 'Chưa có'}</td>`;
                tableBody.appendChild(row);
            });
        }

        function renderIncidentTableTechnician(incidents) {
        const tableBody = dom.incidentTableBodyAdmin; // Tái sử dụng bảng Admin cho Kỹ sư
        tableBody.innerHTML = '';
        if (incidents.length === 0) {
            tableBody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding: 30px;">Bạn chưa được giao nhiệm vụ nào.</td></tr>`;
            return;
        }
        incidents.forEach(inc => {
            const row = document.createElement('tr');
            // Kỹ sư chỉ có nút "Hoàn thành"
            let btn = '';
            if (inc.status === 'in_progress') {
                btn = `<button class="resolve-btn" data-id="${inc._id}" data-new-status="resolved">Báo cáo Hoàn thành</button>`;
            } else {
                btn = '<span style="color:green"><i class="fas fa-check"></i> Xong</span>';
            }

            row.innerHTML = `
                <td>${new Date(inc.createdAt).toLocaleDateString('vi-VN')}</td>
                <td>${departments[inc.departmentKey]}</td>
                <td>${inc.equipmentName}</td>
                <td>${inc.serial}</td>
                <td>${escapeHtml(inc.problemDescription)}<br><small style="color:red">Ghi chú: ${escapeHtml(inc.notes || '')}</small></td>
                <td><span class="incident-status ${inc.status}">${inc.status}</span></td>
                <td>${btn}</td>
            `;
            tableBody.appendChild(row);
        });
        }

        dom.incidentForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const payload = { equipmentSerial: dom.incidentEquipmentSelect.value, problemDescription: document.getElementById('problem-description').value };
            if(!payload.equipmentSerial || !payload.problemDescription) { 
                Swal.fire('Lỗi', 'Vui lòng điền đầy đủ thông tin.', 'warning');
                return; 
            }
            try {
                await fetchWithAuth(`${API_BASE_URL}/api/incidents`, { method: 'POST', body: JSON.stringify(payload) });
                Swal.fire('Thành công', 'Gửi báo cáo sự cố thành công!', 'success');
                dom.incidentForm.reset();
                renderIncidentView();
                if(userProfile.role === 'admin') { fetchNotifications(); }
            } catch (error) { handleApiError(error, "Gửi báo cáo"); }
        });
        
        dom.incidentTableBodyAdmin.addEventListener('click', async (e) => {
            // Tìm xem người dùng có bấm vào nút nào không (kể cả bấm vào icon bên trong nút)
            const target = e.target.closest('button');
            if (!target) return;

            const incidentId = target.dataset.id;

            // TRƯỜNG HỢP 1: Bấm nút GIAO VIỆC (MỚI)
            if (target.classList.contains('btn-assign')) {
                openAssignModal(incidentId); // Gọi hàm mở modal
                return;
            }

            // TRƯỜNG HỢP 2: Bấm nút XỬ LÝ / HOÀN THÀNH (CŨ)
            if (target.classList.contains('resolve-btn')) {
                const newStatus = target.dataset.newStatus;
                // Nếu là Kỹ sư bấm Hoàn thành -> Không cần nhập nhiều, xác nhận luôn
                if (userProfile.role === 'technician') {
                    Swal.fire({
                        title: 'Xác nhận hoàn thành?',
                        text: "Bạn đã xử lý xong sự cố này?",
                        icon: 'question',
                        showCancelButton: true,
                        confirmButtonText: 'Đúng, đã xong!'
                    }).then(async (result) => {
                        if (result.isConfirmed) {
                            try {
                                await fetchWithAuth(`${API_BASE_URL}/api/incidents/${incidentId}`, { 
                                    method: 'PUT', 
                                    body: JSON.stringify({ status: 'resolved' }) 
                                });
                                Swal.fire('Thành công', 'Đã báo cáo hoàn thành!', 'success');
                                renderIncidentView();
                            } catch(e) { handleApiError(e, "Hoàn thành"); }
                        }
                    });
                } else {
                    // Logic cũ cho Admin nhập ghi chú nhanh (nếu cần)
                    // ...
                }
            }

            // TRƯỜNG HỢP 3: Bấm nút XÓA
            if (target.classList.contains('incident-delete-btn')) {
                Swal.fire({
                    title: 'Xóa báo cáo?',
                    text: "Không thể hoàn tác!",
                    icon: 'warning',
                    showCancelButton: true,
                    confirmButtonColor: '#d33',
                    confirmButtonText: 'Xóa'
                }).then(async (result) => {
                    if (result.isConfirmed) {
                        try {
                            await fetchWithAuth(`${API_BASE_URL}/api/incidents/${incidentId}`, { method: 'DELETE' });
                            Swal.fire('Đã xóa', '', 'success');
                            renderIncidentView();
                        } catch (error) { handleApiError(error, "Xóa"); }
                    }
                });
            }
        });
        
        document.getElementById('print-report-btn').addEventListener('click', () => {
            const selectedEquipmentOption = dom.incidentEquipmentSelect.options[dom.incidentEquipmentSelect.selectedIndex];
            const equipmentText = selectedEquipmentOption.value ? selectedEquipmentOption.text : '';
            const equipmentSerial = selectedEquipmentOption.value || '';
            let equipmentName = equipmentText;
            if (equipmentText.includes('(Serial:')) {
                equipmentName = equipmentText.split('(Serial:')[0].trim();
            }

            const reportData = {
                department: document.getElementById('incident-department').value,
                phone: document.getElementById('incident-phone').value,
                reportDate: document.getElementById('incident-date').value,
                equipmentName: equipmentName,
                serial: equipmentSerial,
                problem: document.getElementById('problem-description').value
            };

            const printContent = `
                <!DOCTYPE html>
                <html lang="vi">
                <head>
                    <title>Phiếu Báo Hỏng Thiết Bị Y Tế</title>
                    <style>
                        body { font-family: 'Times New Roman', Times, serif; font-size: 13pt; margin: 40px; color: black; }
                        .header { text-align: center; margin-bottom: 20px; }
                        .header h2 { font-size: 14pt; font-weight: bold; text-transform: uppercase; margin: 0; }
                        .section { margin-top: 15px; }
                        .section-title { font-weight: bold; text-transform: uppercase; margin-bottom: 10px; }
                        .info-line { margin-bottom: 8px; }
                        table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 12pt; }
                        th, td { border: 1px solid black; padding: 8px; text-align: left; vertical-align: top; }
                        th { font-weight: bold; text-align: center; white-space: nowrap; }
                        .signatures { display: flex; justify-content: space-evenly; align-items: flex-end; }
                        .signature-block { width: 30%; text-align: center; }
                        .signature-block .role { font-weight: bold; min-height: 4em; padding-bottom: 40px; }
                        .signature-block .signature-name { font-style: italic; }
                        .page-break { page-break-before: always; }
                    </style>
                </head>
                <body>
                    <div class="header">
                        <h2>PHIẾU BÁO HỎNG THIẾT BỊ Y TẾ</h2>
                    </div>
                    
                    <div class="section">
                        <p class="section-title">A. Phần báo hỏng</p>
                        <p class="info-line"><strong>I. Thông tin chung</strong></p>
                        <p class="info-line" style="margin-left: 20px;"><strong>Khoa báo hỏng:</strong> ${reportData.department}</p>
                        <p class="info-line" style="margin-left: 20px;"><strong>Số điện thoại:</strong> ${reportData.phone}</p>
                        <p class="info-line" style="margin-left: 20px;"><strong>Ngày báo hỏng:</strong> ${reportData.reportDate}</p>
                        <p class="info-line"><strong>II. Thông tin báo hỏng</strong></p>
                        <table>
                            <thead>
                                <tr><th>Tên thiết bị</th><th>Số serial</th><th>Nguyên nhân hỏng</th></tr>
                            </thead>
                            <tbody>
                                <tr>
                                    <td style="height: 80px;">${reportData.equipmentName}</td>
                                    <td>${reportData.serial}</td>
                                    <td>${reportData.problem}</td>
                                </tr>
                            </tbody>
                        </table>
                        <p class="info-line" style="margin-top: 15px;"><strong>III. Xác nhận từ khoa phòng</strong></p>
                        <div style="text-align: right; font-style: italic; margin-bottom: 10px;">Ngày...Tháng...Năm...</div>
                        <div class="signatures" style="justify-content: space-around;">
                            <div class="signature-block" style="width: 45%;">
                                <p class="role">Ý kiến của người có thẩm quyền giải quyết</p>
                                <p class="signature-name">(Ký, Họ tên)</p>
                            </div>
                            <div class="signature-block" style="width: 45%;">
                                <p class="role">Trưởng Khoa, Phòng</p>
                                <p class="signature-name">(Ký, Họ tên)</p>
                            </div>
                        </div>
                    </div>

                    <div class="section page-break">
                        <p class="section-title">B. Phần thực hiện sửa chữa</p>
                        <table>
                            <thead>
                                <tr><th rowspan="2">STT</th><th rowspan="2">Tên vật tư cần thay thế</th><th rowspan="2">Đơn vị tính</th><th colspan="3">Dự toán</th><th colspan="3">Quyết toán</th></tr>
                                <tr><th>S.lượng</th><th>Đ. Giá</th><th>T. Tiền</th><th>S.lượng</th><th>Đ. Giá</th><th>T. Tiền</th></tr>
                            </thead>
                            <tbody>
                                ${Array(4).fill('<tr><td style="height: 25px;"></td><td></td><td></td><td></td><td></td><td></td><td></td><td></td><td></td></tr>').join('')}
                            </tbody>
                        </table>
                        <p class="info-line" style="margin-top: 10px;"><strong>Đã tạm ứng số tiền:</strong> .....................................................</p>
                        <p class="info-line"><strong>Phiếu chi số:</strong> ...................................................   Ngày...Tháng...Năm...</p>
                    </div>

                    <div class="section">
                        <p class="section-title">C. Xác nhận chung</p>
                        <div style="text-align: right; font-style: italic; margin-bottom: 10px;">Ngày...Tháng...Năm...</div>
                        <div class="signatures">
                            <div class="signature-block">
                                <p class="role">Khoa, Phòng xác nhận<br>công tác hoàn tất</p>
                                <p class="signature-name">(Ký, Họ tên)</p>
                            </div>
                            <div class="signature-block">
                                <p class="role">Phụ trách bộ phận SC</p>
                                <p class="signature-name">(Ký, Họ tên)</p>
                            </div>
                            <div class="signature-block">
                                <p class="role">Người thực hiện công tác</p>
                                <p class="signature-name">(Ký, Họ tên)</p>
                            </div>
                        </div>
                    </div>
                </body>
                </html>
            `;

            const printWindow = window.open('', '', 'height=800,width=900');
            printWindow.document.write(printContent);
            printWindow.document.close();
            setTimeout(() => {
                printWindow.focus();
                printWindow.print();
            }, 250);
        });
        
        async function renderMaintenanceView() {
            try {
                const response = await fetchWithAuth(`${API_BASE_URL}/api/maintenance`);
                if (!response.ok) throw new Error("Không thể tải danh sách bảo trì");
                const schedules = await response.json();
                updateMaintenanceTable(schedules);
            } catch (error) {
                handleApiError(error, "Tải dữ liệu bảo trì");
            }
        }

        function updateMaintenanceTable(schedules) {
            const tableBody = dom.maintenanceTableBody;
            tableBody.innerHTML = ''; 

            if (schedules.length === 0) {
                tableBody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding: 30px;">Chưa có lịch bảo trì nào.</td></tr>`;
                return;
            }

            const statusMap = {
                scheduled: { text: 'Đã lên lịch', class: 'maintenance' },
                in_progress: { text: 'Đang tiến hành', class: 'info' },
                completed: { text: 'Hoàn thành', class: 'success' },
                canceled: { text: 'Đã hủy', class: 'inactive' }
            };

            schedules.forEach(item => {
                const row = document.createElement('tr');
                const deptName = departments[item.departmentKey] || 'N/A';
                const scheduleDate = new Date(item.scheduleDate).toLocaleDateString('vi-VN');
                const completionDate = item.completionDate ? new Date(item.completionDate).toLocaleDateString('vi-VN') : 'Chưa có';
                const statusInfo = statusMap[item.status] || { text: item.status, class: '' };

                let actionButtons = '';
                if (userProfile.role === 'admin') {
                    actionButtons = `
                        <button class="edit-btn" data-id="${item._id}"><i class="fas fa-edit"></i></button>
                        <button class="delete-btn" data-id="${item._id}"><i class="fas fa-trash"></i></button>
                    `;
                }

                row.innerHTML = `
                    <td>${item.equipmentName}</td>
                    <td>${item.serial}</td>
                    <td>${deptName}</td>
                    <td>${scheduleDate}</td>
                    <td>${completionDate}</td>
                    <td><span class="status ${statusInfo.class}">${statusInfo.text}</span></td>
                    <td class="action-btn-group">${actionButtons}</td>
                `;
                tableBody.appendChild(row);
            });
        }
        
        async function fetchNotifications() {
            try {
                const [countResponse, listResponse] = await Promise.all([
                    fetchWithAuth(`${API_BASE_URL}/api/incidents/unread/count`),
                    fetchWithAuth(`${API_BASE_URL}/api/incidents/unread`)
                ]);
                
                const countData = await countResponse.json();
                const listData = await listResponse.json();

                if (countData.count > 0) {
                    dom.notificationBadge.textContent = countData.count;
                    dom.notificationBadge.style.display = 'block';
                } else {
                    dom.notificationBadge.style.display = 'none';
                }

                renderNotificationDropdown(listData);
            } catch (error) {
                console.error("Lỗi khi lấy thông báo:", error);
            }
        }

        function renderNotificationDropdown(notifications) {
            dom.notificationList.innerHTML = '';
            if (notifications.length === 0) {
                dom.notificationList.innerHTML = '<div class="notification-item" style="text-align: center; color: #888;">Không có thông báo mới</div>';
                return;
            }
            notifications.forEach(item => {
                const deptName = departments[item.departmentKey] || 'Không rõ';
                const itemDiv = document.createElement('a');
                itemDiv.href = "#";
                itemDiv.className = 'notification-item';
                itemDiv.innerHTML = `
                    <p><strong>${deptName}</strong> đã báo hỏng thiết bị <strong>${item.equipmentName}</strong></p>
                    <span>${new Date(item.createdAt).toLocaleString('vi-VN')}</span>
                `;
                itemDiv.addEventListener('click', (e) => {
                    e.preventDefault();
                    switchView('incidents');
                    dom.notificationDropdown.classList.remove('show');
                });
                dom.notificationList.appendChild(itemDiv);
            });
        }
        
        dom.notificationBellContainer.addEventListener('click', (e) => {
            e.stopPropagation();
            dom.notificationDropdown.classList.toggle('show');
        });

        window.addEventListener('click', (e) => {
            if (!dom.notificationBellContainer.contains(e.target)) {
                dom.notificationDropdown.classList.remove('show');
            }
        });

        async function openMaintenanceModal(mode = 'add', data = null) {
            dom.maintenanceForm.reset();
            const editIdInput = document.getElementById('maintenance-edit-id');
            editIdInput.value = '';
            
            const selectedDept = dom.departmentSelect.value;
            if (!selectedDept) {
                Swal.fire('Lỗi', 'Vui lòng chọn một khoa trước khi lên lịch bảo trì.', 'error');
                return;
            }
            
            try {
                const response = await fetchWithAuth(`${API_BASE_URL}/api/equipment/${selectedDept}?limit=1000`);
                const equipmentData = await response.json();
                const selectElement = dom.maintenanceEquipmentSelect;
                selectElement.innerHTML = '<option value="">-- Chọn thiết bị --</option>';
                equipmentData.equipments.forEach(eq => {
                    const option = document.createElement('option');
                    option.value = eq.serial;
                    option.textContent = `${eq.name} (Serial: ${eq.serial})`;
                    selectElement.appendChild(option);
                });
            } catch (error) {
                handleApiError(error, "Tải danh sách thiết bị");
                return;
            }

            if (mode === 'edit' && data) {
                document.getElementById('maintenanceModalTitle').textContent = 'Chỉnh Sửa Lịch Bảo Trì';
                editIdInput.value = data._id;
                dom.maintenanceEquipmentSelect.value = data.serial;
                document.getElementById('scheduleDate').value = data.scheduleDate.split('T')[0];
                document.getElementById('maintenanceType').value = data.type;
                document.getElementById('maintenanceNotes').value = data.notes;
            } else {
                document.getElementById('maintenanceModalTitle').textContent = 'Lên Lịch Bảo Trì Mới';
            }
            dom.maintenanceModal.style.display = 'flex';
        }

        function closeMaintenanceModal() {
            dom.maintenanceModal.style.display = 'none';
        }

        dom.addMaintenanceBtn.addEventListener('click', () => openMaintenanceModal('add'));
        dom.closeMaintenanceModalBtn.addEventListener('click', closeMaintenanceModal);
        dom.cancelMaintenanceBtn.addEventListener('click', closeMaintenanceModal);
        window.addEventListener('click', (e) => {
            if (e.target === dom.maintenanceModal) closeMaintenanceModal();
        });

        dom.maintenanceForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            
            const editId = document.getElementById('maintenance-edit-id').value;
            const isEditing = !!editId;

            const payload = {
                equipmentSerial: document.getElementById('maintenanceEquipmentSelect').value,
                scheduleDate: document.getElementById('scheduleDate').value,
                type: document.getElementById('maintenanceType').value,
                notes: document.getElementById('maintenanceNotes').value,
            };

            if (!payload.equipmentSerial || !payload.scheduleDate) {
                Swal.fire('Lỗi', 'Vui lòng chọn thiết bị và ngày lên lịch.', 'warning');
                return;
            }
            
            const url = isEditing ? `${API_BASE_URL}/api/maintenance/${editId}` : `${API_BASE_URL}/api/maintenance`;
            const method = isEditing ? 'PUT' : 'POST';

            try {
                const response = await fetchWithAuth(url, { method: method, body: JSON.stringify(payload) });
                if (!response.ok) {
                    const errorData = await response.json();
                    throw new Error(errorData.message || 'Thao tác thất bại.');
                }
                Swal.fire({
                    position: 'top-end',
                    icon: 'success',
                    title: isEditing ? 'Cập nhật thành công!' : 'Lên lịch bảo trì thành công!',
                    showConfirmButton: false,
                    timer: 1500
                });
                closeMaintenanceModal();
                renderMaintenanceView(); 
                refreshEquipmentList(1);
            } catch (error) {
                handleApiError(error, isEditing ? 'Cập nhật bảo trì' : 'Lên lịch bảo trì');
            }
        });
        
        dom.maintenanceTableBody.addEventListener('click', async (e) => {
            const target = e.target.closest('button');
            if (!target) return;
            const maintenanceId = target.dataset.id;
            if (!maintenanceId) return;

            if (target.classList.contains('delete-btn')) {
                Swal.fire({
                    title: 'Bạn chắc chắn không?',
                    text: "Bạn sẽ không thể hoàn tác hành động này!",
                    icon: 'warning',
                    showCancelButton: true,
                    confirmButtonColor: '#d33',
                    cancelButtonColor: '#3085d6',
                    confirmButtonText: 'Vâng, xóa nó!',
                    cancelButtonText: 'Hủy bỏ'
                }).then(async (result) => {
                    if (result.isConfirmed) {
                        try {
                            const response = await fetchWithAuth(`${API_BASE_URL}/api/maintenance/${maintenanceId}`, { method: 'DELETE' });
                            if (!response.ok) throw new Error('Xóa lịch bảo trì thất bại');
                            Swal.fire('Đã xóa!', 'Lịch bảo trì đã được xóa.', 'success');
                            renderMaintenanceView();
                        } catch (error) {
                            handleApiError(error, 'Xóa lịch bảo trì');
                        }
                    }
                });
            }

            if (target.classList.contains('edit-btn')) {
                try {
                    const response = await fetchWithAuth(`${API_BASE_URL}/api/maintenance/${maintenanceId}`);
                    if (!response.ok) throw new Error('Không thể lấy thông tin chi tiết.');
                    const data = await response.json();
                    openMaintenanceModal('edit', data);
                } catch(error) {
                    handleApiError(error, 'Lấy thông tin bảo trì');
                }
            }
        });
        
        // ========================================================
        // LOGIC CHO TRANG DASHBOARD
        // ========================================================
        let equipmentChartInstance = null;

        async function renderDashboardView() {
            if (userProfile.role !== 'admin' && userProfile.role !== 'technician') {
                dom.dashboardView.innerHTML = '<p>Bạn không có quyền truy cập trang này.</p>';
                return;
            }
            try {
                const response = await fetchWithAuth(`${API_BASE_URL}/api/dashboard/summary`);
                if (!response.ok) throw new Error("Không thể tải dữ liệu tổng quan");
                const data = await response.json();

                const totalEquipment = Object.values(data.equipmentStats).reduce((a, b) => a + b, 0);
                document.getElementById('db-total-equipment').textContent = totalEquipment;
                document.getElementById('db-new-incidents').textContent = data.newIncidentsCount;
                document.getElementById('db-upcoming-maintenance').textContent = data.upcomingMaintenanceCount;
                renderEquipmentChart(data.equipmentStats);
                renderRecentActivities(data.recentActivities);
            } catch (error) {
                handleApiError(error, "Tải dữ liệu Dashboard");
            }
        }

        function renderEquipmentChart(stats) {
            const ctx = document.getElementById('equipmentStatusChart').getContext('2d');
            const chartData = {
                labels: ['Hoạt động', 'Bảo trì', 'Ngừng hoạt động'],
                datasets: [{
                    label: 'Trạng thái thiết bị',
                    data: [stats.active, stats.maintenance, stats.inactive],
                    backgroundColor: [ '#16a34a', '#d97706', '#dc2626' ],
                    borderColor: '#ffffff',
                    borderWidth: 2,
                    hoverOffset: 6
                }]
            };
            if (equipmentChartInstance) { equipmentChartInstance.destroy(); }
            equipmentChartInstance = new Chart(ctx, {
                type: 'doughnut', data: chartData,
                options: {
                    responsive: true,
                    maintainAspectRatio: true,
                    cutout: '65%',
                    plugins: {
                        legend: { position: 'bottom', labels: { usePointStyle: true, pointStyle: 'circle', padding: 16, font: { family: "'Roboto', system-ui, sans-serif", size: 12.5 }, color: '#5b6472' } },
                        tooltip: { backgroundColor: '#1e293b', padding: 10, cornerRadius: 8, titleFont: { family: "'Roboto', system-ui, sans-serif" }, bodyFont: { family: "'Roboto', system-ui, sans-serif" } }
                    }
                }
            });
        }

        function renderRecentActivities(activities) {
            const listElement = document.getElementById('recentActivityList');
            listElement.innerHTML = '';
            if (activities.length === 0) {
                listElement.innerHTML = '<li>Không có hoạt động nào gần đây.</li>';
                return;
            }
            activities.forEach(act => {
                const li = document.createElement('li');
                li.style.borderBottom = '1px solid #eee';
                li.style.padding = '12px 0';
                let icon, title, details;
                const deptName = departments[act.departmentKey] || 'Không rõ';
                if (act.type === 'incident') {
                    icon = '<i class="fas fa-triangle-exclamation" style="color: var(--danger-color); width: 20px;"></i>';
                    title = `<strong>Sự cố mới:</strong> ${act.equipmentName}`;
                    details = `Khoa ${deptName} vừa báo hỏng.`;
                } else {
                    icon = '<i class="fas fa-wrench" style="color: var(--warning-color); width: 20px;"></i>';
                    title = `<strong>Bảo trì:</strong> ${act.equipmentName}`;
                    details = `Lên lịch bởi ${act.createdBy} - Trạng thái: ${act.status}`;
                }
                li.innerHTML = `
                    <div style="display: flex; align-items: center; gap: 15px;">
                        <span style="font-size: 1.2rem;">${icon}</span>
                        <div style="flex-grow: 1;">
                            <p style="margin: 0; font-weight: 500;">${title}</p>
                            <small style="color: #6c757d;">${details}</small>
                        </div>
                        <small style="color: #6c757d;">${new Date(act.date).toLocaleDateString('vi-VN')}</small>
                    </div>`;
                listElement.appendChild(li);
            });
        }
        
        // ========================================================
        // LOGIC CHO TRANG HỒ SƠ THIẾT BỊ
        // ========================================================
        async function renderProfileView(serial) {
    if (!serial) {
        switchView('equipment');
        return;
    }

    const profileView = dom.profileView;
    profileView.innerHTML = '<p style="text-align:center; padding: 40px;">Đang tải hồ sơ thiết bị...</p>';

    try {
        const response = await fetchWithAuth(`${API_BASE_URL}/api/equipment/profile/${decodeURIComponent(serial)}`);
        if (!response.ok) throw new Error("Không thể tải hồ sơ thiết bị.");
        const data = await response.json();

        profileView.innerHTML = `
            <div class="main-header">
                <h1 class="view-title">Hồ sơ: ${data.details.name}</h1>
                <div class="header-actions">
                    <button id="print-qr-btn" class="action-button" style="background-color: var(--dark-color);"><i class="fas fa-print"></i> In Mã QR</button>
                    <button id="back-to-list-btn" class="action-button"><i class="fas fa-arrow-left"></i> Quay lại</button>
                </div>
            </div>
            
            <div id="profile-content" style="display: grid; grid-template-columns: 280px 1fr; gap: 25px;">
                <div id="profile-info-card">
                    <div id="qrcode-container" style="width: 250px; margin: 0 auto; padding: 15px; border: 1px solid #ddd; background: white; margin-bottom: 20px; text-align:center;"></div>
                    
                    <div style="background: #f8f9fa; padding: 15px; border-radius: 8px; border: 1px solid #dee2e6; margin-bottom: 20px;">
                        <h4 style="color: var(--primary-color); margin-bottom: 10px; border-bottom: 1px solid #ccc; padding-bottom: 5px;">
                            <i class="fas fa-chart-line"></i> Phân tích Hiệu suất
                        </h4>
                        <div class="form-group" style="margin-bottom: 10px;">
                            <label style="font-size: 12px;">Từ ngày:</label>
                            <input type="date" id="eff-start-date" style="padding: 5px;">
                        </div>
                        <div class="form-group" style="margin-bottom: 10px;">
                            <label style="font-size: 12px;">Đến ngày:</label>
                            <input type="date" id="eff-end-date" style="padding: 5px;">
                        </div>
                        <button id="calc-efficiency-btn" style="width: 100%; padding: 8px; background: var(--success-color); color: white; border: none; border-radius: 4px; cursor: pointer;">
                            Tính toán
                        </button>
                        <div id="efficiency-result" style="margin-top: 15px; display: none; text-align: center;">
                            <div style="font-size: 30px; font-weight: bold; color: var(--primary-color);" id="eff-percent">0%</div>
                            <div style="font-size: 12px; color: #666;">Hiệu suất trung bình</div>
                            <div style="font-size: 13px; margin-top: 5px; font-weight: 500;" id="eff-hours">0h/ngày</div>
                            <div class="eff-coverage" id="eff-coverage"></div>
                        </div>
                    </div>
                    <div id="profile-details">
                        <h3 style="color: var(--primary-color); margin-bottom: 15px; border-bottom: 1px solid #eee; padding-bottom: 10px;">Thông tin chi tiết</h3>
                        <div style="font-size: 15px; line-height: 2.2;">
                            <p><strong>Số Serial:</strong> ${data.details.serial}</p>
                            <p><strong>Hãng sản xuất:</strong> ${data.details.manufacturer}</p>
                            <p><strong>Năm sử dụng:</strong> ${data.details.year}</p>
                            <p><strong>Khoa:</strong> ${departments[data.details.department]}</p>
                            <p><strong>Tình trạng:</strong> <span class="status ${data.details.status}">${{active: 'Hoạt động', maintenance: 'Bảo trì', inactive: 'Ngừng HĐ'}[data.details.status]}</span></p>
                        </div>
                    </div>
                </div>
                
                <div id="profile-history">
                    <h3 style="margin-bottom: 15px; border-bottom: 2px solid var(--light-color); padding-bottom: 10px;">Lịch sử & Hồ sơ</h3>
                    <div>
                        <h4 style="margin-bottom: 10px; font-weight: 500;">Quản lý Hồ sơ & Tài liệu</h4>
                        <div class="document-section">
                            <form id="documentUploadForm">
                                <input type="hidden" id="doc-equipment-id" value="${data.details._id}">
                                <div class="form-row">
                                    <div class="form-group">
                                        <label>Loại tài liệu</label>
                                        <select id="documentType">
                                            <option value="contract">Hợp đồng</option>
                                            <option value="co">CO (Chứng nhận xuất xứ)</option>
                                            <option value="cq">CQ (Chứng nhận chất lượng)</option>
                                            <option value="inspection">Kiểm định</option>
                                            <option value="other">Khác</option>
                                        </select>
                                    </div>
                                    <div class="form-group">
                                        <label>Chọn file (PDF, ảnh)</label>
                                        <input type="file" id="documentFile" required>
                                    </div>
                                </div>
                                <button type="submit" class="action-button" style="width: 100%; justify-content: center;"><i class="fas fa-upload"></i> Tải lên</button>
                            </form>
                            <table class="generic-table" style="margin-top: 15px;">
                                <thead><tr><th>Loại</th><th>Tên File</th><th>Ngày Tải Lên</th><th>Hành Động</th></tr></thead>
                                <tbody id="document-list-tbody"></tbody>
                            </table>
                        </div>
                    </div>
                    <div>
                        <h4 style="margin-top: 20px; margin-bottom: 10px; font-weight: 500;">Nhật ký Sử dụng hàng tuần</h4>
                        <div style="max-height: 200px; overflow-y: auto; border: 1px solid #eee; border-radius: 5px; margin-bottom: 20px;"><table class="generic-table"><thead><tr><th>Tuần</th><th>Ngày Ghi</th><th>Người Ghi</th><th>Tình Trạng</th><th>Ghi Chú</th></tr></thead><tbody id="usage-log-tbody"></tbody></table></div>
                    </div>
                    <div>
                        <h4 style="margin-bottom: 10px; font-weight: 500;">Lịch sử Sự cố</h4>
                        <div style="max-height: 200px; overflow-y: auto; border: 1px solid #eee; border-radius: 5px; margin-bottom: 20px;"><table class="generic-table"><thead><tr><th>Ngày báo cáo</th><th>Mô tả</th><th>Trạng thái</th></tr></thead><tbody id="profile-incidents-tbody"></tbody></table></div>
                    </div>
                    <div>
                        <h4 style="margin-bottom: 10px; font-weight: 500;">Lịch sử Bảo trì</h4>
                        <div style="max-height: 200px; overflow-y: auto; border: 1px solid #eee; border-radius: 5px;"><table class="generic-table"><thead><tr><th>Ngày lên lịch</th><th>Ngày hoàn thành</th><th>Trạng thái</th></tr></thead><tbody id="profile-maintenance-tbody"></tbody></table></div>
                    </div>
                </div>
            </div>`;

        // --- CODE MỚI: XỬ LÝ NÚT TÍNH HIỆU SUẤT ---
        // Set mặc định ngày: Đầu tháng đến Hôm nay
        const todayVN = vnTodayStr(); // theo giờ Việt Nam (không dùng toISOString trực tiếp vì bị lệch múi giờ)
        document.getElementById('eff-end-date').value = todayVN;
        document.getElementById('eff-start-date').value = `${todayVN.slice(0, 7)}-01`;

        document.getElementById('calc-efficiency-btn').addEventListener('click', async () => {
            const start = document.getElementById('eff-start-date').value;
            const end = document.getElementById('eff-end-date').value;
            const resultBox = document.getElementById('efficiency-result');

            if(!start || !end) { Swal.fire('Lỗi', 'Vui lòng chọn ngày', 'warning'); return; }

            // Hiệu ứng loading nhẹ
            document.getElementById('calc-efficiency-btn').textContent = 'Đang tính...';
            
            try {
                const res = await fetchWithAuth(`${API_BASE_URL}/api/reports/machine-efficiency`, {
                    method: 'POST',
                    body: JSON.stringify({ equipmentId: data.details._id, startDate: start, endDate: end })
                });
                const report = await res.json();
                if (!res.ok) throw new Error(report.message || 'Không thể tính toán');
                
                // Hiển thị kết quả
                document.getElementById('eff-percent').textContent = `${report.efficiencyPercent}%`;
                
                // Tô màu theo mức độ: bình thường (xanh) / cao (vàng) / quá tải (đỏ)
                const levelColor = { normal: '#16a34a', high: '#d97706', overload: '#dc2626' }[report.level] || '#16a34a';
                const levelText = { normal: 'Mức sử dụng bình thường', high: 'Mức sử dụng cao', overload: 'Quá tải' }[report.level] || '';
                document.getElementById('eff-percent').style.color = levelColor;

                document.getElementById('eff-hours').textContent = `TB: ${report.avgHoursPerDay} giờ / ngày — ${levelText}`;
                const cov = document.getElementById('eff-coverage');
                cov.textContent = `Dựa trên ${report.loggedDays}/${report.totalDays} ngày có ghi nhận (${report.coveragePercent}%). Hiệu suất = giờ chạy TB ÷ ${report.ratedHoursPerDay}h.` +
                    (report.coveragePercent < 70 ? ' ⚠ Dữ liệu chưa đầy đủ, kết quả chỉ mang tính tham khảo.' : '');
                cov.className = 'eff-coverage' + (report.coveragePercent < 70 ? ' low' : '');
                resultBox.style.display = 'block';

            } catch (err) {
                console.error(err);
                Swal.fire('Lỗi', err.message || 'Không thể tính toán', 'error');
            } finally {
                document.getElementById('calc-efficiency-btn').textContent = 'Tính toán';
            }
        });
        
        // --- LOGIC MỚI: TẢI VÀ HIỂN THỊ NHẬT KÝ SỬ DỤNG ---
        const logResponse = await fetchWithAuth(`${API_BASE_URL}/api/logs/equipment/${data.details._id}`);
        const logs = await logResponse.json();
        renderUsageLogHistory(logs);
        // ----------------------------------------------------
        // --- CHỈ THÊM 2 DÒNG NÀY ĐỂ SỬA LỖI ẨN TÀI LIỆU ---
        fetchWithAuth(`${API_BASE_URL}/api/documents/${data.details._id}`).then(res => res.json()).then(docs => renderDocumentList(docs));
        fetchWithAuth(`${API_BASE_URL}/api/logs/equipment/${data.details._id}`).then(res => res.json()).then(logs => renderUsageLogHistory(logs));
        // Tạo QR Code
        const qrCodeContainer = document.getElementById('qrcode-container');
        new QRCode(qrCodeContainer, {
            text: `https://resilient-dieffenbachia-5881b7.netlify.app/qr-landing.html?serial=${encodeURIComponent(data.details.serial)}`,
            width: 220, height: 220, colorDark : "#000000", colorLight : "#ffffff", correctLevel : QRCode.CorrectLevel.H
        });
        
        // Gắn sự kiện cho các nút
        document.getElementById('back-to-list-btn').addEventListener('click', () => switchView('equipment'));
        document.getElementById('print-qr-btn').addEventListener('click', () => {
            const qrImageSrc = qrCodeContainer.querySelector('img').src;
            printQRCode(qrImageSrc, data.details.name, data.details.serial, departments[data.details.department]);
        });

        // Gắn sự kiện cho form upload và danh sách tài liệu
        document.getElementById('documentUploadForm').addEventListener('submit', handleDocumentUpload);
        document.getElementById('document-list-tbody').addEventListener('click', handleDocumentDelete);

        // Đổ dữ liệu vào các bảng lịch sử (giữ nguyên)
        const incidentBody = document.getElementById('profile-incidents-tbody');
        if (data.incidents.length > 0) {
            incidentBody.innerHTML = '';
            data.incidents.forEach(inc => {
                const statusMap = { new: 'Mới', in_progress: 'Đang xử lý', resolved: 'Đã giải quyết' };
                incidentBody.innerHTML += `<tr><td>${new Date(inc.createdAt).toLocaleDateString('vi-VN')}</td><td>${escapeHtml(inc.problemDescription)}</td><td><span class="incident-status ${inc.status}">${statusMap[inc.status]}</span></td></tr>`;
            });
        } else { incidentBody.innerHTML = '<tr><td colspan="3" style="text-align:center;">Không có lịch sử sự cố.</td></tr>'; }

        const maintenanceBody = document.getElementById('profile-maintenance-tbody');
        if (data.maintenanceHistory.length > 0) {
             maintenanceBody.innerHTML = '';
             const statusMap = { scheduled: 'Đã lên lịch', in_progress: 'Đang tiến hành', completed: 'Hoàn thành', canceled: 'Đã hủy' };
             data.maintenanceHistory.forEach(main => {
                maintenanceBody.innerHTML += `<tr><td>${new Date(main.scheduleDate).toLocaleDateString('vi-VN')}</td><td>${main.completionDate ? new Date(main.completionDate).toLocaleDateString('vi-VN') : 'Chưa có'}</td><td><span class="status ${main.status}">${statusMap[main.status]}</span></td></tr>`;
            });
        } else { maintenanceBody.innerHTML = '<tr><td colspan="3" style="text-align:center;">Không có lịch sử bảo trì.</td></tr>'; }

    } catch (error) {
        handleApiError(error, "Tải hồ sơ thiết bị");
        profileView.innerHTML = '<p style="text-align:center; padding: 40px; color: var(--danger-color);">Đã xảy ra lỗi khi tải dữ liệu.</p>';
    }
}

        // ========================================================
        // LOGIC CHO QUẢN LÝ NGƯỜI DÙNG
        // ========================================================
        async function renderUsersView() {
            try {
                const response = await fetchWithAuth(`${API_BASE_URL}/api/users`);
                if (!response.ok) throw new Error("Không thể tải danh sách người dùng");
                const users = await response.json();
                
                dom.usersTableBody.innerHTML = '';
                if (users.length === 0) {
                    dom.usersTableBody.innerHTML = `<tr><td colspan="4" style="text-align:center; padding: 30px;">Không có người dùng nào.</td></tr>`;
                    return;
                }
                users.forEach(user => {
                    const row = document.createElement('tr');
                    const deptName = departments[user.departmentKey] || 'Chưa gán';
                    row.innerHTML = `
                        <td>${user.username}</td>
                        <td>${deptName}</td>
                        <td>${new Date(user.createdAt).toLocaleDateString('vi-VN')}</td>
                        <td class="action-btn-group">
                            <button class="edit-btn user-edit-btn" data-id="${user._id}"><i class="fas fa-edit"></i></button>
                            <button class="delete-btn user-delete-btn" data-id="${user._id}" data-username="${user.username}"><i class="fas fa-trash"></i></button>
                        </td>
                    `;
                    dom.usersTableBody.appendChild(row);
                });
            } catch (error) {
                handleApiError(error, "Tải danh sách người dùng");
            }
        }

        function openUserModal(mode = 'add', userData = null) {
            dom.userForm.reset();
            document.getElementById('edit-userId').value = '';
            const userPassInput = document.getElementById('userPassword');
            const userUsernameInput = document.getElementById('userUsername');
            
            const deptSelect = document.getElementById('userDepartment');
            deptSelect.innerHTML = '<option value="">-- Chọn khoa --</option>';
            for (const key in departments) {
                const option = document.createElement('option');
                option.value = key;
                option.textContent = departments[key];
                deptSelect.appendChild(option);
            }
            
            if (mode === 'edit' && userData) {
                document.getElementById('userModalTitle').textContent = 'Chỉnh sửa Người dùng';
                document.getElementById('edit-userId').value = userData._id;
                userUsernameInput.value = userData.username;
                userUsernameInput.readOnly = true;
                deptSelect.value = userData.departmentKey;
                userPassInput.required = false;
            } else {
                document.getElementById('userModalTitle').textContent = 'Thêm Người dùng mới';
                userUsernameInput.readOnly = false;
                userPassInput.required = true;
            }
            dom.userModal.style.display = 'flex';
        }

        function closeUserModal() {
            dom.userModal.style.display = 'none';
        }

        dom.addUserBtn.addEventListener('click', () => openUserModal('add'));
        dom.closeUserModalBtn.addEventListener('click', closeUserModal);
        dom.cancelUserBtn.addEventListener('click', closeUserModal);
        window.addEventListener('click', (e) => {
            if (e.target === dom.userModal) closeUserModal();
        });

        dom.userForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const userId = document.getElementById('edit-userId').value;
            const isEditing = !!userId;
            
            const payload = {
                username: document.getElementById('userUsername').value,
                password: document.getElementById('userPassword').value,
                departmentKey: document.getElementById('userDepartment').value
            };

            if (isEditing && !payload.password) {
                delete payload.password;
            }

            const url = isEditing ? `${API_BASE_URL}/api/users/${userId}` : `${API_BASE_URL}/api/users`;
            const method = isEditing ? 'PUT' : 'POST';

            try {
                const response = await fetchWithAuth(url, { method: method, body: JSON.stringify(payload) });
                if (!response.ok) {
                    const errData = await response.json();
                    throw new Error(errData.message);
                }
                Swal.fire('Thành công', `Thao tác với người dùng ${payload.username} thành công!`, 'success');
                closeUserModal();
                renderUsersView();
            } catch (error) {
                handleApiError(error, "Lưu người dùng");
            }
        });

        dom.usersTableBody.addEventListener('click', (e) => {
            const deleteBtn = e.target.closest('.user-delete-btn');
            if (deleteBtn) {
                const userId = deleteBtn.dataset.id;
                const username = deleteBtn.dataset.username;
                Swal.fire({
                    title: `Bạn có chắc muốn xóa người dùng "${username}"?`,
                    text: "Hành động này không thể hoàn tác!",
                    icon: 'warning',
                    showCancelButton: true,
                    confirmButtonColor: '#d33',
                    cancelButtonText: 'Hủy'
                }).then(async (result) => {
                    if (result.isConfirmed) {
                        try {
                            await fetchWithAuth(`${API_BASE_URL}/api/users/${userId}`, { method: 'DELETE' });
                            Swal.fire('Đã xóa!', 'Người dùng đã được xóa.', 'success');
                            renderUsersView();
                        } catch (error) {
                            handleApiError(error, "Xóa người dùng");
                        }
                    }
                });
                return;
            }

            const editBtn = e.target.closest('.user-edit-btn');
            if (editBtn) {
                const userId = editBtn.dataset.id;
                const row = editBtn.closest('tr');
                const username = row.cells[0].textContent;
                const deptName = row.cells[1].textContent;
                const deptKey = Object.keys(departments).find(key => departments[key] === deptName);
                
                openUserModal('edit', { _id: userId, username: username, departmentKey: deptKey });
            }
        });

        async function checkAuth() {
        const token = getToken();
        if (!token) { showLoginView(); ptReveal(); return; }
        userProfile = getUserProfile();
        if(!userProfile || !userProfile.role) { logout(); return; }
        try {
        await loadInitialData();
        showMainAppView();
        
        // Phân luồng hiển thị sau khi đăng nhập
        if (userProfile.role === 'admin' || userProfile.role === 'technician') switchView('dashboard');
                else switchView('equipment');

    } catch (error) { logout(); }
}

        dom.loginForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            dom.loginError.textContent = '';
            const username = document.getElementById('username').value;
            const password = document.getElementById('password').value;
            try {
                const response = await fetch(`${API_BASE_URL}/api/auth/login`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, password })
                });
                const data = await response.json();
                if (!response.ok) throw new Error(data.message || 'Đăng nhập thất bại.');
                saveToken(data.token);
                saveUserProfile(data.token);
                await ptCover(); // quét màn che rồi mới tải dữ liệu trang chính
                PT.brand.classList.add('show');
                await checkAuth();
            } catch (error) {
                dom.loginError.textContent = error.message;
            }
        });
        
        dom.logoutBtn.addEventListener('click', logout);
        // ========================================================
        // LOGIC NHẬP FILE EXCEL (TÍNH NĂNG MỚI)
        // ========================================================
       const importBtn = document.getElementById('importExcelBtn');
       const fileInput = document.getElementById('excelFileInput');

importBtn.addEventListener('click', () => {
    // Khi bấm nút "Nhập", ta sẽ kích hoạt input file ẩn
    fileInput.click();
});

fileInput.addEventListener('change', (event) => {
    const file = event.target.files[0];
    if (!file) return;

    const selectedDeptKey = dom.departmentSelect.value;
    if (!selectedDeptKey) {
        Swal.fire('Lỗi', 'Vui lòng chọn một khoa trước khi nhập dữ liệu!', 'warning');
        return;
    }

    Swal.fire({
        title: 'Đang xử lý file...',
        text: 'Vui lòng chờ trong giây lát.',
        allowOutsideClick: false,
        didOpen: () => {
            Swal.showLoading();
        }
    });

    const reader = new FileReader();
    reader.onload = async (e) => {
        try {
            const data = new Uint8Array(e.target.result);
            const workbook = XLSX.read(data, { type: 'array' });
            const firstSheetName = workbook.SheetNames[0];
            const worksheet = workbook.Sheets[firstSheetName];
            
            // Chuyển sheet thành JSON
            const jsonData = XLSX.utils.sheet_to_json(worksheet);

            if (jsonData.length === 0) {
                throw new Error("File Excel rỗng hoặc không có dữ liệu.");
            }

            // Map tên cột trong Excel sang key của API
            const mappedData = jsonData.map(row => ({
                name: row['Tên Thiết Bị'],
                serial: row['Số Serial'],
                manufacturer: row['Hãng Sản Xuất'],
                year: row['Năm Sử Dụng'],
                accessories: row['Phụ Kiện'],
                description: row['Mô Tả']
            }));

            // Lọc ra những dòng không có Tên hoặc Serial
            const validData = mappedData.filter(item => item.name && item.serial);
            const invalidCount = mappedData.length - validData.length;

            if (validData.length === 0) {
                throw new Error("Không có dòng dữ liệu hợp lệ nào (thiếu Tên hoặc Serial).");
            }
            
            const response = await fetchWithAuth(`${API_BASE_URL}/api/equipment/batch-import/${selectedDeptKey}`, {
                method: 'POST',
                body: JSON.stringify(validData)
            });

            const result = await response.json();
            if (!response.ok) {
                throw new Error(result.message || "Lỗi không xác định từ server.");
            }

            let resultText = `${result.message}`;
            if (invalidCount > 0) {
                resultText += ` Ngoài ra, có ${invalidCount} dòng bị bỏ qua do thiếu Tên hoặc Serial.`;
            }
            if (result.errors && result.errors.length > 0) {
                resultText += '<br><br><strong>Chi tiết lỗi:</strong><br>' + result.errors.join('<br>');
            }

            Swal.fire({
                title: 'Hoàn tất!',
                html: resultText,
                icon: 'success'
            });

            // Tải lại danh sách thiết bị để thấy dữ liệu mới
            refreshEquipmentList(1);

        } catch (error) {
            handleApiError(error, "Nhập dữ liệu từ Excel");
        } finally {
            // Reset input file để có thể chọn lại cùng 1 file
            fileInput.value = '';
        }
    };
    reader.readAsArrayBuffer(file);
});
        function printQRCode(qrImageSrc, equipmentName, serial, departmentName) {
    const printWindow = window.open('', '_blank');
    printWindow.document.write(`
        <html>
            <head>
                <title>In Mã QR - ${equipmentName}</title>
                <style>
                    /* Quy định khổ giấy và loại bỏ lề mặc định của trình duyệt */
                    @page {
                        size: A4;
                        margin: 0;
                    }
                    body {
                        margin: 0;
                        padding: 1cm; /* Thêm một chút lề để tránh bị cắt khi in */
                        box-sizing: border-box;
                        font-family: 'Roboto', sans-serif;
                        width: 210mm; /* Chiều rộng khổ A4 */
                        height: 297mm; /* Chiều cao khổ A4 */
                        display: flex;
                        flex-direction: column;
                        justify-content: center;
                        align-items: center;
                    }
                    .print-container {
                        text-align: center;
                        border: 3px solid black;
                        padding: 20px;
                        width: 180mm; /* Chiều rộng vùng nội dung */
                    }
                    /* Phóng to ảnh QR Code */
                    img {
                        width: 150mm;
                        height: 150mm;
                        display: block;
                        margin: 0 auto 20mm; /* Canh giữa và tạo khoảng cách với text */
                    }
                    /* Phóng to chữ */
                    h3 {
                        margin: 10mm 0 5mm 0;
                        font-size: 28pt;
                        font-weight: bold;
                    }
                    p {
                        margin: 3mm 0;
                        font-size: 20pt;
                    }
                </style>
            </head>
            <body>
                <div class="print-container">
                    <img src="${qrImageSrc}" alt="QR Code">
                    <h3>${equipmentName}</h3>
                    <p>Serial: ${serial}</p>
                    <p>Khoa: ${departmentName || 'N/A'}</p>
                </div>
                <script>
                    window.onload = function() {
                        window.print();
                        window.onafterprint = function() {
                            window.close();
                        }
                    }
                <\/script>
            </body>
        </html>
    `);
    printWindow.document.close();
}

        // LOGIC CHO TRANG BÁO CÁO (TÍNH NĂNG MỚI)
// ========================================================
let departmentChartInstance = null;

function renderReportsView() {
    // Đặt ngày mặc định là ngày đầu tháng và ngày hiện tại
    const today = new Date();
    const firstDayOfMonth = new Date(today.getFullYear(), today.getMonth(), 1);
    
    // Định dạng lại cho đúng với input type="date" (YYYY-MM-DD)
    dom.reportStartDate.value = firstDayOfMonth.toISOString().split('T')[0];
    dom.reportEndDate.value = today.toISOString().split('T')[0];
}

dom.viewReportBtn.addEventListener('click', async () => {
    const startDate = dom.reportStartDate.value;
    const endDate = dom.reportEndDate.value;

    if (!startDate || !endDate) {
        Swal.fire('Lỗi', 'Vui lòng chọn đầy đủ ngày bắt đầu và kết thúc.', 'warning');
        return;
    }

    Swal.fire({
        title: `Đang tạo báo cáo từ ${startDate} đến ${endDate}...`,
        allowOutsideClick: false,
        didOpen: () => { Swal.showLoading(); }
    });

    try {
        const response = await fetchWithAuth(`${API_BASE_URL}/api/reports/monthly-summary?startDate=${startDate}&endDate=${endDate}`);
        if(!response.ok) {
            const errData = await response.json();
            throw new Error(errData.message);
        }
        const data = await response.json();

        // Hiển thị kết quả (logic này giữ nguyên)
        document.getElementById('report-total-incidents').textContent = data.totalIncidents;
        document.getElementById('report-resolved-incidents').textContent = data.resolvedIncidents;
        const resolutionRate = data.totalIncidents > 0 ? ((data.resolvedIncidents / data.totalIncidents) * 100).toFixed(1) : 0;
        document.getElementById('report-resolution-rate').textContent = `${resolutionRate}%`;
        renderDepartmentChart(data.incidentsByDepartment);
        dom.reportResults.style.display = 'block';
        Swal.close();

        // --- LOGIC MỚI ĐỂ HIỂN THỊ NÚT IN ---
        const printBtn = document.getElementById('printReportBtn');
        printBtn.style.display = 'inline-flex'; // Hiển thị nút
        // Gắn sự kiện click để gọi hàm in với dữ liệu vừa lấy được
        printBtn.onclick = () => printMonthlyReport(data, startDate, endDate); 
        // ------------------------------------

    } catch (error) {
        handleApiError(error, "Tạo báo cáo");
    }
});

// Thêm logic cho các nút chọn nhanh
document.querySelectorAll('.preset-btn').forEach(button => {
    button.addEventListener('click', () => {
        const range = button.dataset.range;
        const today = new Date();
        let startDate, endDate;

        if (range === 'this-month') {
            startDate = new Date(today.getFullYear(), today.getMonth(), 1);
            endDate = today;
        } else if (range === 'last-month') {
            startDate = new Date(today.getFullYear(), today.getMonth() - 1, 1);
            endDate = new Date(today.getFullYear(), today.getMonth(), 0);
        } else if (range === 'this-year') {
            startDate = new Date(today.getFullYear(), 0, 1);
            endDate = today;
        }
        
        dom.reportStartDate.value = startDate.toISOString().split('T')[0];
        dom.reportEndDate.value = endDate.toISOString().split('T')[0];
        // Tự động bấm nút xem báo cáo
        dom.viewReportBtn.click();
    });
});

function renderDepartmentChart(chartData) {
    const ctx = document.getElementById('departmentReportChart').getContext('2d');
    const labels = chartData.map(d => d.departmentName);
    const data = chartData.map(d => d.count);

    if (departmentChartInstance) {
        departmentChartInstance.destroy();
    }

    departmentChartInstance = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'Số sự cố',
                data: data,
                backgroundColor: 'rgba(37, 99, 235, 0.75)',
                borderColor: '#2563eb',
                borderWidth: 1,
                borderRadius: 6,
                borderSkipped: false,
                maxBarThickness: 48,
                hoverBackgroundColor: '#1d4ed8'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: { stepSize: 1, color: '#5b6472', font: { family: "'Roboto', system-ui, sans-serif" } },
                    grid: { color: '#e4e8ef' }
                },
                x: {
                    ticks: { color: '#5b6472', font: { family: "'Roboto', system-ui, sans-serif" } },
                    grid: { display: false }
                }
            },
            plugins: {
                legend: { display: false },
                tooltip: { backgroundColor: '#1e293b', padding: 10, cornerRadius: 8 }
            }
        }
    });
}
        // LOGIC IN QR CODE HÀNG LOẠT
// ========================================================
document.getElementById('bulkPrintQrBtn').addEventListener('click', async () => {
    const selectedDeptKey = dom.departmentSelect.value;
    if (!selectedDeptKey) {
        Swal.fire('Lỗi', 'Vui lòng chọn một khoa để in QR hàng loạt!', 'warning');
        return;
    }
    const departmentName = departments[selectedDeptKey];

    Swal.fire({
        title: `Đang tạo file in cho khoa ${departmentName}...`,
        text: 'Việc này có thể mất một lúc tùy vào số lượng thiết bị. Vui lòng chờ.',
        allowOutsideClick: false,
        didOpen: () => { Swal.showLoading(); }
    });

    try {
        // Lấy TẤT CẢ thiết bị của khoa (đặt limit rất lớn)
        const response = await fetchWithAuth(`${API_BASE_URL}/api/equipment/${selectedDeptKey}?limit=10000`);
        if (!response.ok) throw new Error("Không thể tải danh sách thiết bị.");
        
        const data = await response.json();
        const equipments = data.equipments;

        if (equipments.length === 0) {
            Swal.fire('Thông báo', `Khoa ${departmentName} không có thiết bị nào để in.`, 'info');
            return;
        }

        // Mở một cửa sổ mới để chuẩn bị nội dung in
        const printWindow = window.open('', '_blank');
        printWindow.document.write(`
            <html>
                <head>
                    <title>In Hàng Loạt Mã QR - ${departmentName}</title>
                    <style>
                        @page { size: A4; margin: 0; }
                        body { margin: 0; padding: 0; font-family: 'Roboto', sans-serif; }
                        .page-container {
                            width: 210mm;
                            height: 297mm;
                            padding: 1cm;
                            box-sizing: border-box;
                            display: flex;
                            flex-direction: column;
                            justify-content: center;
                            align-items: center;
                            page-break-after: always; /* Quan trọng: Ngắt trang sau mỗi mã QR */
                        }
                        .print-container { text-align: center; border: 3px solid black; padding: 20px; width: 180mm; }
                        img { width: 150mm; height: 150mm; display: block; margin: 0 auto 20mm; }
                        h3 { margin: 10mm 0 5mm 0; font-size: 28pt; font-weight: bold; }
                        p { margin: 3mm 0; font-size: 20pt; }
                    </style>
                </head>
                <body>
                    </body>
            </html>
        `);

        // Tạo một div ẩn để sinh mã QR
        const tempQrDiv = document.createElement('div');
        tempQrDiv.style.display = 'none';
        document.body.appendChild(tempQrDiv);

        // Lặp qua từng thiết bị để tạo HTML cho từng trang
        for (const equipment of equipments) {
            tempQrDiv.innerHTML = ''; // Xóa QR cũ
            new QRCode(tempQrDiv, {
                text: `https://resilient-dieffenbachia-5881b7.netlify.app/qr-landing.html?serial=${encodeURIComponent(equipment.serial)}`,
                width: 600,
                height: 600,
                correctLevel : QRCode.CorrectLevel.H
            });
            
            const canvas = tempQrDiv.querySelector('canvas');
            const qrImageSrc = canvas.toDataURL("image/png");
            const pageHtml = `
                <div class="page-container">
                    <div class="print-container">
                        <img src="${qrImageSrc}" alt="QR Code">
                        <h3>${equipment.name}</h3>
                        <p>Serial: ${equipment.serial}</p>
                        <p>Khoa: ${departmentName}</p>
                    </div>
                </div>
            `;
            printWindow.document.body.innerHTML += pageHtml;
        }

        document.body.removeChild(tempQrDiv); // Xóa div tạm
        
        // Thêm script để tự động mở hộp thoại in
        const printScript = printWindow.document.createElement('script');
        printScript.innerHTML = `
            window.onload = function() {
                window.print();
                window.onafterprint = function() { window.close(); }
            }
        `;
        printWindow.document.body.appendChild(printScript);
        printWindow.document.close();
        Swal.close();

    } catch (error) {
        handleApiError(error, "Tạo file in hàng loạt");
    }
});
        // LOGIC IN BÁO CÁO (TÍNH NĂNG MỚI)
// ========================================================
function printMonthlyReport(reportData, startDate, endDate) {
    // Lấy ảnh của biểu đồ
    const chartImage = departmentChartInstance ? departmentChartInstance.toBase64Image() : '';

    // Tạo bảng HTML cho danh sách khoa phòng
    let departmentRows = '';
    reportData.incidentsByDepartment.forEach(dept => {
        departmentRows += `<tr><td>${dept.departmentName}</td><td>${dept.count}</td></tr>`;
    });
    if (reportData.incidentsByDepartment.length === 0) {
        departmentRows = '<tr><td colspan="2">Không có dữ liệu.</td></tr>';
    }

    const printWindow = window.open('', '_blank');
    printWindow.document.write(`
        <html>
            <head>
                <title>Báo cáo Sự cố từ ${startDate} đến ${endDate}</title>
                <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;500;700&display=swap" rel="stylesheet">
                <style>
                    @page { size: A4; margin: 1.5cm; }
                    body { font-family: 'Roboto', sans-serif; color: #333; }
                    h1 { text-align: center; color: #007bff; border-bottom: 2px solid #007bff; padding-bottom: 10px; }
                    h2 { color: #343a40; border-bottom: 1px solid #ccc; padding-bottom: 5px; margin-top: 30px;}
                    .summary-grid { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 20px; text-align: center; margin: 20px 0; }
                    .summary-card { background-color: #f8f9fa; padding: 15px; border-radius: 8px; border: 1px solid #eee; }
                    .summary-card .value { font-size: 28px; font-weight: bold; color: #007bff; }
                    table { width: 100%; border-collapse: collapse; margin-top: 15px; }
                    th, td { border: 1px solid #ccc; padding: 10px; text-align: left; }
                    th { background-color: #f2f2f2; }
                    .chart-container { text-align: center; margin-top: 30px; }
                    .chart-container img { max-width: 90%; }
                </style>
            </head>
            <body>
                <h1>BÁO CÁO TÌNH HÌNH SỰ CỐ THIẾT BỊ</h1>
                <p style="text-align: center;">Thời gian: Từ ngày ${startDate} đến ngày ${endDate}</p>
                
                <h2>I. Tóm tắt số liệu</h2>
                <div class="summary-grid">
                    <div class="summary-card">
                        <p>Tổng Sự Cố</p>
                        <p class="value">${reportData.totalIncidents}</p>
                    </div>
                    <div class="summary-card">
                        <p>Đã Giải Quyết</p>
                        <p class="value">${reportData.resolvedIncidents}</p>
                    </div>
                    <div class="summary-card">
                        <p>Tỷ Lệ Giải Quyết</p>
                        <p class="value">${reportData.totalIncidents > 0 ? ((reportData.resolvedIncidents / reportData.totalIncidents) * 100).toFixed(1) : 0}%</p>
                    </div>
                </div>

                <h2>II. Thống kê theo Khoa/Phòng</h2>
                <table>
                    <thead>
                        <tr>
                            <th>Tên Khoa/Phòng</th>
                            <th>Số lượng Sự cố</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${departmentRows}
                    </tbody>
                </table>
                
                <div class="chart-container">
                    <h2>III. Biểu đồ trực quan</h2>
                    <img src="${chartImage}" alt="Biểu đồ thống kê">
                </div>
            </body>
        </html>
    `);
    printWindow.document.close();
    
    // Đợi ảnh và CSS tải xong rồi mới in
    setTimeout(() => {
        printWindow.print();
        printWindow.close();
    }, 500);
}
// ========================================================
// GHI NHẬT KÝ TUẦN & GHI BÙ
// Khoa có thể chọn bất kỳ tuần nào từ tháng 01/2026 đến nay để ghi bù.
// ========================================================
// Ngày bắt đầu áp dụng phần mềm: được ghi bù từ mốc này (phải trùng GO_LIVE_DATE trong config/usage.js của server)
const GO_LIVE_DATE = '2026-01-01';
const LOG_STATUS_TEXT = { operational: 'Hoạt động tốt', minor_issue: 'Có vấn đề nhỏ', not_in_use: 'Không sử dụng' };

function defaultWeekFor(item) {
    const cur = weekStartOfStr(vnTodayStr());
    if (!item || item.needsLog) return cur;
    return (item.missingWeeks && item.missingWeeks[0]) || cur; // tuần đã qua gần nhất còn thiếu
}

function renderWeekPicker() {
    const picker = document.getElementById('logWeekPicker');
    const selected = document.getElementById('log-week-start').value;
    const cur = weekStartOfStr(vnTodayStr());
    const first = weekStartOfStr(GO_LIVE_DATE);
    const onlyMissing = document.getElementById('logOnlyMissing').checked;
    picker.innerHTML = '';
    let missingCount = 0;
    for (let ws = cur, i = 0; ws >= first; ws = addDaysStr(ws, -7), i++) {
        const logged = !!logModalItem && (logModalItem.loggedWeeks || []).includes(ws);
        const missing = !!logModalItem && (i === 0 ? !!logModalItem.needsLog : (logModalItem.missingWeeks || []).includes(ws));
        if (missing) missingCount++;
        if (onlyMissing && !missing && ws !== selected) continue;
        const title = i === 0 ? 'Tuần này' : (i === 1 ? 'Tuần trước' : `${i} tuần trước`);
        const chip = document.createElement('button');
        chip.type = 'button';
        chip.dataset.week = ws;
        chip.className = 'week-chip' + (ws === selected ? ' selected' : '') + (logged ? ' done' : '') + (missing ? ' missing' : '');
        chip.innerHTML = `<strong>${title}</strong>${fmtWeekLabel(ws)}` +
            (logged ? '<i class="fas fa-circle-check wc-state" title="Đã ghi"></i>' : (missing ? '<i class="fas fa-circle-exclamation wc-state" title="Chưa ghi"></i>' : ''));
        picker.appendChild(chip);
    }
    const sum = document.getElementById('logWeekSummary');
    if (logModalItem) {
        sum.innerHTML = missingCount > 0
            ? `Còn thiếu <b class="bad">${missingCount} tuần</b> kể từ tháng 01/2026 (cuộn xuống để xem hết, tuần cũ nằm phía dưới).`
            : '<span class="good"><i class="fas fa-circle-check"></i> Đã ghi nhật ký đầy đủ các tuần đã qua.</span>';
    } else sum.textContent = '';
    // cuộn tới tuần đang chọn
    const sel = picker.querySelector('.week-chip.selected');
    if (sel) picker.scrollTop = Math.max(0, sel.offsetTop - picker.offsetTop - 8);
    updateWeekHint();
}

function updateWeekHint() {
    const ws = document.getElementById('log-week-start').value;
    const isPast = ws < weekStartOfStr(vnTodayStr());
    const alreadyLogged = logModalItem && (logModalItem.loggedWeeks || []).includes(ws);
    const hint = document.getElementById('logWeekHint');
    let text = `Đang ghi cho tuần ${fmtWeekLabel(ws)}`;
    if (isPast) text += ' — GHI BÙ cho tuần đã qua';
    if (alreadyLogged) text += '. Tuần này đã có nhật ký, lưu sẽ cập nhật lại.';
    hint.textContent = text;
    hint.className = 'week-hint' + (isPast ? ' backfill' : '');
    document.getElementById('bulkLogSubmitBtn').innerHTML =
        `<i class="fas fa-check-double"></i> Áp dụng cho tất cả thiết bị còn lại (${isPast ? 'bù ' : ''}tuần ${fmtWeekLabel(ws)})`;
}

document.getElementById('logWeekPicker').addEventListener('click', (e) => {
    const chip = e.target.closest('.week-chip');
    if (!chip) return;
    document.getElementById('log-week-start').value = chip.dataset.week;
    renderWeekPicker();
});
document.getElementById('logOnlyMissing').addEventListener('change', renderWeekPicker);

// equipment = null  -> chế độ GHI HÀNG LOẠT cho cả khoa (dùng từ thông báo "còn thiếu")
let logModalItem = null;
function openUsageLogModal(equipment, weekStart) {
    logModalItem = equipment || null;
    dom.usageLogForm.reset();
    document.getElementById('logOnlyMissing').checked = false;
    document.getElementById('log-equipment-id').value = equipment ? equipment._id : '';
    document.getElementById('log-equipment-name').value = equipment ? equipment.name : '';
    document.getElementById('log-week-start').value = weekStart || defaultWeekFor(equipment);
    document.getElementById('log-equipment-group').style.display = equipment ? '' : 'none';
    document.getElementById('logSaveSingleBtn').style.display = equipment ? '' : 'none';
    document.getElementById('usageLogModalTitle').textContent = equipment ? 'Ghi Nhật ký Sử dụng Tuần' : 'Ghi bù nhật ký cho cả khoa';
    renderWeekPicker();
    dom.usageLogModal.style.display = 'flex';
}

function closeUsageLogModal() {
    dom.usageLogModal.style.display = 'none';
}

// Sau khi ghi/ghi bù: làm mới danh sách và thông báo "còn thiếu"
let refreshTimer = null;
function refreshAfterUsageChange() {
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => {
        refreshEquipmentList(currentPage || 1, true);
    }, 300);
}

// Ghi nhật ký cho MỘT thiết bị (có thể chọn tuần để ghi bù)
dom.usageLogForm.addEventListener('submit', async (e) => {
    e.preventDefault(); // Ngăn trang tải lại
    if (!logModalItem) return;
    const weekStart = document.getElementById('log-week-start').value;
    const payload = {
        equipmentId: document.getElementById('log-equipment-id').value,
        status: document.getElementById('logStatus').value,
        notes: document.getElementById('logNotes').value,
        weekStart
    };
    const saveBtn = document.getElementById('logSaveSingleBtn');
    saveBtn.disabled = true;
    try {
        const response = await fetchWithAuth(`${API_BASE_URL}/api/logs`, { method: 'POST', body: JSON.stringify(payload) });
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(data.message || 'Không thể ghi nhật ký.');

        // Cập nhật ngay trạng thái của thiết bị để ô chọn tuần đổi sang "đã ghi"
        const item = logModalItem;
        const cur = weekStartOfStr(vnTodayStr());
        item.loggedWeeks = [...new Set([...(item.loggedWeeks || []), weekStart])];
        item.missingWeeks = (item.missingWeeks || []).filter(w => w !== weekStart);
        if (weekStart === cur) item.needsLog = false;
        showToast(data.message || 'Đã ghi nhật ký.');
        refreshAfterUsageChange();

        // Tự chuyển sang tuần còn thiếu tiếp theo của thiết bị này; hết thì đóng
        const todo = [...(item.missingWeeks || []), ...(item.needsLog ? [cur] : [])].sort();
        const nextWeek = todo.find(w => w > weekStart) || todo.filter(w => w < weekStart).pop() || null;
        if (nextWeek) {
            document.getElementById('log-week-start').value = nextWeek;
            document.getElementById('logNotes').value = '';
            renderWeekPicker();
        } else {
            closeUsageLogModal();
        }
    } catch (error) {
        handleApiError(error, "Ghi nhật ký");
    } finally {
        saveBtn.disabled = false;
    }
});

// Ghi hàng loạt cho cả khoa (có thể loại trừ một số thiết bị) cho tuần đang chọn
async function confirmAndBulkLog(excludeIds) {
    const status = document.getElementById('logStatus').value;
    const notes = document.getElementById('logNotes').value;
    const weekStart = document.getElementById('log-week-start').value;
    const isPast = weekStart < weekStartOfStr(vnTodayStr());
    const exceptText = excludeIds.length ? `, ngoại trừ <b>${excludeIds.length}</b> thiết bị đã chọn` : '';

    const confirm = await Swal.fire({
        title: 'Xác nhận ghi hàng loạt?',
        html: `Áp dụng tình trạng <b>${LOG_STATUS_TEXT[status] || status}</b> cho các thiết bị của khoa chưa có nhật ký <b>tuần ${fmtWeekLabel(weekStart)}</b>${isPast ? ' (ghi bù)' : ''}${exceptText}.`,
        icon: 'warning',
        showCancelButton: true,
        confirmButtonColor: '#3085d6',
        cancelButtonColor: '#d33',
        confirmButtonText: 'Vâng, xác nhận!',
        cancelButtonText: 'Hủy'
    });
    if (!confirm.isConfirmed) return;

    Swal.fire({ title: 'Đang xử lý...', allowOutsideClick: false, didOpen: () => { Swal.showLoading() } });
    try {
        const response = await fetchWithAuth(`${API_BASE_URL}/api/logs/bulk`, {
            method: 'POST',
            body: JSON.stringify({ status, notes, excludeIds, weekStart })
        });
        const resultData = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(resultData.message || 'Không thể ghi hàng loạt.');

        await Swal.fire('Thành công!', resultData.message, 'success');
        closeUsageLogModal();
        refreshAfterUsageChange();
    } catch (error) {
        handleApiError(error, "Ghi nhật ký hàng loạt");
    }
}

document.getElementById('bulkLogSubmitBtn').addEventListener('click', () => confirmAndBulkLog([]));

dom.closeUsageLogModalBtn.addEventListener('click', closeUsageLogModal);
window.addEventListener('click', (e) => {
    if (e.target === dom.usageLogModal) closeUsageLogModal();
});

// ========================================================
// GHI NHẬT KÝ HÀNG LOẠT (NGOẠI TRỪ MỘT SỐ THIẾT BỊ)
// ========================================================
function closeBulkLogExceptionModal() {
    dom.bulkLogExceptionModal.style.display = 'none';
}

dom.closeBulkLogExceptionModalBtn.addEventListener('click', closeBulkLogExceptionModal);
dom.cancelBulkLogExceptionBtn.addEventListener('click', closeBulkLogExceptionModal);
window.addEventListener('click', (e) => {
    if (e.target === dom.bulkLogExceptionModal) closeBulkLogExceptionModal();
});

dom.bulkLogExceptBtn.addEventListener('click', async () => {
    const weekStart = document.getElementById('log-week-start').value;
    Swal.fire({ title: 'Đang tải danh sách thiết bị...', allowOutsideClick: false, didOpen: () => { Swal.showLoading() } });

    try {
        // Lấy danh sách TẤT CẢ thiết bị của khoa, không phân trang
        const response = await fetchWithAuth(`${API_BASE_URL}/api/equipment/${encodeURIComponent(userProfile.departmentKey)}?limit=10000`);
        if (!response.ok) throw new Error("Không thể tải danh sách thiết bị.");
        const data = await response.json();
        // Chỉ liệt kê thiết bị CHƯA có nhật ký của tuần đang chọn (những thiết bị sẽ bị ghi hàng loạt)
        const equipments = (data.equipments || []).filter(eq => !(eq.loggedWeeks || []).includes(weekStart));

        dom.exceptionListContainer.innerHTML = '';
        if (equipments.length === 0) {
            dom.exceptionListContainer.innerHTML = `<p>Không còn thiết bị nào chưa ghi nhật ký tuần ${fmtWeekLabel(weekStart)}.</p>`;
        } else {
            equipments.forEach(eq => {
                dom.exceptionListContainer.insertAdjacentHTML('beforeend', `
                    <div style="display: flex; align-items: center; padding: 8px 0; border-bottom: 1px solid #f0f0f0;">
                        <input type="checkbox" id="exc-${escapeHtml(eq._id)}" value="${escapeHtml(eq._id)}" style="width: 20px; height: 20px; margin-right: 15px;">
                        <label for="exc-${escapeHtml(eq._id)}" style="font-weight: 500; cursor: pointer;">${escapeHtml(eq.name)} <span style="color: #6c757d;">(Serial: ${escapeHtml(eq.serial)})</span></label>
                    </div>`);
            });
        }
        Swal.close();
        dom.bulkLogExceptionModal.style.display = 'flex';
    } catch (error) {
        handleApiError(error, "Tải danh sách thiết bị");
    }
});

dom.confirmBulkLogExceptionBtn.addEventListener('click', () => {
    const excludeIds = [...document.querySelectorAll('#exception-list-container input[type="checkbox"]:checked')].map(cb => cb.value);
    closeBulkLogExceptionModal();
    confirmAndBulkLog(excludeIds);
});

// ========================================================
// GIỜ SỬ DỤNG HẰNG NGÀY: LỊCH GHI / GHI BÙ THEO NGÀY
// Bấm vào thanh giờ sử dụng -> mở lịch theo tháng (từ tháng 01/2026 đến nay).
// Ngày màu đỏ = chưa ghi, bấm vào để ghi bù.
// ========================================================
const du = { id: null, name: '', days: [], selected: null, dirty: false, today: null, month: null, goLive: GO_LIVE_DATE };
const MONTH_NAMES = ['01','02','03','04','05','06','07','08','09','10','11','12'];
const fmtMonth = (ym) => `Tháng ${ym.slice(5, 7)}/${ym.slice(0, 4)}`;

function duMissingDays() { // các ngày đã qua chưa ghi (cũ -> mới)
    return du.days.filter(d => d.hours === null && d.date < du.today && !d.beforeCreation).map(d => d.date);
}
function duMonths() { // danh sách tháng từ lúc bắt đầu áp dụng đến hôm nay
    const out = [];
    for (let ym = du.goLive.slice(0, 7); ym <= du.today.slice(0, 7); ) {
        out.push(ym);
        let y = Number(ym.slice(0, 4)), m = Number(ym.slice(5, 7)) + 1;
        if (m > 12) { m = 1; y++; }
        ym = `${y}-${String(m).padStart(2, '0')}`;
    }
    return out;
}

async function openDailyUsageModal(id, name, preselectDate) {
    du.id = id; du.name = name || ''; du.dirty = false;
    Swal.fire({ title: 'Đang tải...', allowOutsideClick: false, didOpen: () => { Swal.showLoading() } });
    try {
        const res = await fetchWithAuth(`${API_BASE_URL}/api/equipment/usage/${id}/history`);
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.message || 'Không thể tải lịch sử giờ sử dụng.');
        Swal.close();
        du.days = data.days; du.today = data.today; du.goLive = data.goLive || GO_LIVE_DATE;
        closeDuBulk();
        document.getElementById('dailyUsageTitle').textContent = `Giờ sử dụng: ${data.equipmentName || du.name}`;
        const missing = duMissingDays();
        selectDuDate(preselectDate || (missing.length ? missing[missing.length - 1] : du.today));
        document.getElementById('dailyUsageModal').style.display = 'flex';
    } catch (error) {
        handleApiError(error, 'Tải giờ sử dụng');
    }
}

function renderDuSummary() {
    const missing = duMissingDays();
    const inMonth = missing.filter(d => d.slice(0, 7) === du.month).length;
    const box = document.getElementById('dailyUsageSummary');
    if (missing.length === 0) {
        box.innerHTML = `<span class="good"><i class="fas fa-circle-check"></i> Đã ghi đầy đủ</span> giờ sử dụng từ ${fmtFullDate(du.goLive).split(', ').pop()} đến nay.`;
    } else {
        box.innerHTML = `Còn thiếu <span class="bad">${missing.length} ngày</span> kể từ ${fmtFullDate(du.goLive).split(', ').pop()}` +
            ` (<b>${inMonth}</b> ngày trong ${fmtMonth(du.month).toLowerCase()}). Bấm vào ngày <b>màu đỏ</b> để ghi bù, hoặc chọn tháng khác ở trên.`;
    }
    document.getElementById('duSaveNextBtn').style.display = missing.filter(d => d !== du.selected).length ? '' : 'none';
}

function renderDuMonthNav() {
    const months = duMonths();
    const missing = duMissingDays();
    const sel = document.getElementById('duMonthSelect');
    sel.innerHTML = months.map(ym => {
        const n = missing.filter(d => d.slice(0, 7) === ym).length;
        return `<option value="${ym}"${ym === du.month ? ' selected' : ''}>${fmtMonth(ym)}${n ? ` — thiếu ${n} ngày` : ' — đủ'}</option>`;
    }).join('');
    const idx = months.indexOf(du.month);
    document.getElementById('duPrevMonth').disabled = idx <= 0;
    document.getElementById('duNextMonth').disabled = idx >= months.length - 1;
}

function renderDuCalendar() {
    const cal = document.getElementById('dailyUsageCalendar');
    cal.innerHTML = '';
    const monthDays = du.days.filter(d => d.date.slice(0, 7) === du.month);
    if (monthDays.length === 0) return;
    const [y, m, d] = monthDays[0].date.split('-').map(Number);
    const offset = (new Date(Date.UTC(y, m - 1, d)).getUTCDay() + 6) % 7; // T2 = cột đầu
    for (let i = 0; i < offset; i++) cal.insertAdjacentHTML('beforeend', '<div class="du-cell empty"></div>');

    monthDays.forEach((day) => {
        const recorded = day.hours !== null;
        const isToday = day.date === du.today;
        const isMissing = !recorded && !isToday && !day.beforeCreation;
        const parts = day.date.split('-');
        let val = '—';
        if (recorded) val = `${day.hours}h`;
        else if (isToday) val = 'Nhập';
        else if (isMissing) val = 'Chưa ghi';

        const cell = document.createElement('button');
        cell.type = 'button';
        cell.dataset.date = day.date;
        cell.title = fmtFullDate(day.date) + (recorded ? (day.estimated ? ' — số ƯỚC TÍNH, bấm để nhập số thực tế' : (day.backfilled ? ' — đã ghi bù' : ' — đã ghi')) : (isMissing ? ' — CHƯA GHI, bấm để ghi bù' : ''));
        cell.className = 'du-cell' +
            (recorded ? (day.estimated ? ' estimated' : (day.backfilled ? ' backfilled' : ' logged')) : '') +
            (isMissing ? ' missing' : '') + (isToday ? ' today' : '') + (isToday && !recorded ? ' pending' : '') +
            (day.date === du.selected ? ' selected' : '');
        cell.innerHTML = `<span class="du-day">${parseInt(parts[2], 10)}</span><span class="du-val">${val}</span>`;
        cal.appendChild(cell);
    });
}

function setDuMonth(ym) {
    du.month = ym;
    // chuyển tháng -> chọn luôn ngày còn thiếu gần nhất của tháng đó (hoặc ngày cuối nếu đủ)
    const days = du.days.filter(d => d.date.slice(0, 7) === ym);
    const miss = duMissingDays().filter(d => d.slice(0, 7) === ym);
    selectDuDate(miss.length ? miss[miss.length - 1] : days[days.length - 1].date);
}

function updateDuEditor() {
    const day = du.days.find(x => x.date === du.selected);
    if (!day) return;
    const isToday = du.selected === du.today;
    const recorded = day.hours !== null;
    let tag = '';
    if (isToday) tag = '<span class="tag now">Hôm nay</span>';
    else if (recorded && day.estimated) tag = '<span class="tag est">Số ước tính</span>';
    else if (recorded) tag = day.backfilled ? '<span class="tag back">Đã ghi bù</span>' : '<span class="tag back">Đã ghi</span>';
    else tag = '<span class="tag miss">Chưa ghi</span>';
    document.getElementById('duSelectedLabel').innerHTML = `${fmtFullDate(du.selected)} ${tag}`;

    const note = document.getElementById('duNote');
    if (!isToday) {
        note.className = 'du-note backfill';
        note.textContent = day.estimated
            ? `Ngày ${fmtDM(du.selected)} đang là số ƯỚC TÍNH (${day.hours} giờ) do hệ thống điền. Nếu Khoa có số liệu thực tế, hãy kéo thanh và lưu để thay thế.`
            : `Bạn đang GHI BÙ cho ngày đã qua (${fmtDM(du.selected)}).` + (day.loggedBy ? ` Lần ghi trước bởi: ${day.loggedBy}.` : '');
    } else {
        note.className = 'du-note';
        note.textContent = 'Kéo thanh để chọn số giờ máy hoạt động hôm nay.';
    }
    updateDuReadout();
    document.getElementById('duSaveBtn').disabled = !du.dirty;
    document.getElementById('duSaveNextBtn').disabled = !du.dirty;
}

function updateDuReadout() {
    const h = Number(document.getElementById('duRange').value);
    const out = document.getElementById('duReadout');
    out.textContent = `${h} giờ`;
    out.style.color = usageColor(h);
    document.getElementById('duPercent').textContent = `${Math.round(h / 24 * 100)}% công suất (24h)`;
}

function selectDuDate(date) {
    du.selected = date;
    du.month = date.slice(0, 7);
    du.dirty = false;
    const day = du.days.find(x => x.date === date);
    document.getElementById('duRange').value = day && day.hours !== null ? day.hours : 0;
    renderDuMonthNav();
    renderDuCalendar();
    renderDuSummary();
    updateDuEditor();
}

async function saveDailyUsage(goNext) {
    const date = du.selected;
    const hours = Number(document.getElementById('duRange').value);
    const saveBtn = document.getElementById('duSaveBtn'), nextBtn = document.getElementById('duSaveNextBtn');
    saveBtn.disabled = true; nextBtn.disabled = true;
    try {
        const res = await fetchWithAuth(`${API_BASE_URL}/api/equipment/usage/${du.id}`, {
            method: 'PUT',
            body: JSON.stringify({ dailyUsage: hours, date })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.message || 'Cập nhật thất bại');

        const day = du.days.find(x => x.date === date);
        day.hours = data.hours; day.backfilled = data.backfilled; day.loggedBy = userProfile.username;
        showToast(data.message || 'Đã cập nhật giờ sử dụng.');
        refreshAfterUsageChange();

        let nextDate = date;
        if (goNext) {
            const missing = duMissingDays(); // cũ -> mới
            const after = missing.find(d => d > date);          // ngày thiếu kế tiếp (mới hơn)
            const before = missing.filter(d => d < date).pop(); // không còn -> quay lại ngày thiếu gần nhất cũ hơn
            if (after || before) nextDate = after || before;
            else showToast('Đã ghi bù đủ các ngày còn thiếu!');
        }
        selectDuDate(nextDate);
    } catch (error) {
        handleApiError(error, 'Cập nhật giờ sử dụng');
        updateDuEditor();
    }
}

function closeDailyUsageModal() { document.getElementById('dailyUsageModal').style.display = 'none'; }

document.getElementById('dailyUsageCalendar').addEventListener('click', (e) => {
    const cell = e.target.closest('.du-cell');
    if (!cell || !cell.dataset.date) return;
    selectDuDate(cell.dataset.date);
});
document.getElementById('duMonthSelect').addEventListener('change', (e) => setDuMonth(e.target.value));
document.getElementById('duPrevMonth').addEventListener('click', () => { const m = duMonths(); setDuMonth(m[Math.max(0, m.indexOf(du.month) - 1)]); });
document.getElementById('duNextMonth').addEventListener('click', () => { const m = duMonths(); setDuMonth(m[Math.min(m.length - 1, m.indexOf(du.month) + 1)]); });
document.getElementById('duRange').addEventListener('input', () => { du.dirty = true; updateDuEditor(); });
// Chỉ nút nhanh của ô chỉnh 1 ngày (trước đây chọn nhầm nút của phần ghi hàng loạt nên bấm 0h/4h/8h... không có tác dụng)
document.querySelector('#dailyUsageModal .du-editor .du-quick').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-h]');
    if (!btn) return;
    document.getElementById('duRange').value = btn.dataset.h;
    du.dirty = true;
    updateDuEditor();
});
document.getElementById('duSaveBtn').addEventListener('click', () => saveDailyUsage(false));
document.getElementById('duSaveNextBtn').addEventListener('click', () => saveDailyUsage(true));
document.getElementById('closeDailyUsageBtn').addEventListener('click', closeDailyUsageModal);
document.getElementById('duCloseBtn').addEventListener('click', closeDailyUsageModal);
document.getElementById('dailyUsageModal').addEventListener('click', (e) => {
    if (e.target.id === 'dailyUsageModal') closeDailyUsageModal();
});

// ========================================================
// GHI HÀNG LOẠT GIỜ SỬ DỤNG (ghi bù 100-200 ngày chỉ bằng vài cú bấm)
// ========================================================
const duBulkEl = (id) => document.getElementById(id);

function openDuBulk() {
    const missing = duMissingDays();
    const yesterday = addDaysStr(du.today, -1);
    ['duBulkFrom', 'duBulkTo'].forEach(id => { duBulkEl(id).min = du.goLive; duBulkEl(id).max = du.today; });
    duBulkEl('duBulkFrom').value = missing.length ? missing[0] : du.goLive;
    duBulkEl('duBulkTo').value = yesterday >= duBulkEl('duBulkFrom').value ? yesterday : du.today;
    duBulkEl('duBulkOverwrite').checked = false;
    duBulkEl('duBulkBox').style.display = '';
    duBulkEl('duBulkToggle').style.display = 'none';
}
function closeDuBulk() {
    duBulkEl('duBulkBox').style.display = 'none';
    duBulkEl('duBulkToggle').style.display = '';
}

async function reloadDuHistory() {
    const res = await fetchWithAuth(`${API_BASE_URL}/api/equipment/usage/${du.id}/history`);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.message || 'Không thể tải lại lịch sử giờ sử dụng.');
    du.days = data.days; du.today = data.today;
}

async function applyDuBulk() {
    const from = duBulkEl('duBulkFrom').value, to = duBulkEl('duBulkTo').value;
    const hours = Number(duBulkEl('duBulkRange').value);
    if (!from || !to) { Swal.fire('Chưa chọn ngày', 'Vui lòng chọn "Từ ngày" và "Đến ngày".', 'warning'); return; }
    if (from > to) { Swal.fire('Khoảng ngày chưa đúng', '"Từ ngày" phải trước hoặc bằng "Đến ngày".', 'warning'); return; }
    const body = {
        equipmentId: du.id, scope: duBulkEl('duBulkScope').value, from, to, hours,
        mode: duBulkEl('duBulkMode').value, overwrite: duBulkEl('duBulkOverwrite').checked
    };
    const applyBtn = duBulkEl('duBulkApply');
    applyBtn.disabled = true;
    try {
        // Bước 1: xem trước (chưa lưu) để người dùng biết chính xác sẽ ghi bao nhiêu ngày
        let res = await fetchWithAuth(`${API_BASE_URL}/api/usage/bulk-fill`, { method: 'POST', body: JSON.stringify({ ...body, dryRun: true }) });
        let data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.message || 'Không thể xem trước.');
        if (data.daysWritten === 0) {
            Swal.fire('Không có ngày nào cần ghi', 'Trong khoảng đã chọn, các ngày đều đã có số liệu (hoặc nằm trước ngày thiết bị được thêm vào hệ thống). Nếu muốn thay số liệu cũ, hãy tích "Ghi đè".', 'info');
            return;
        }
        const notes = [];
        if (data.skippedExisting) notes.push(`${data.skippedExisting} ô đã có số liệu sẽ được giữ nguyên`);
        if (data.skippedBeforeCreation) notes.push(`${data.skippedBeforeCreation} ô trước ngày thiết bị được thêm vào hệ thống sẽ bỏ qua`);
        if (data.overwrittenDays) notes.push(`<b>${data.overwrittenDays}</b> ngày đã có số liệu sẽ bị GHI ĐÈ`);
        if (data.replacedEstimates) notes.push(`${data.replacedEstimates} ngày đang là số ƯỚC TÍNH sẽ được thay bằng số liệu thực tế`);
        const confirm = await Swal.fire({
            title: 'Xác nhận ghi hàng loạt?',
            html: `Ghi <b>${data.daysWritten}</b> ngày, mỗi ngày <b>${hours} giờ</b>, từ ${fmtFullDate(from).split(', ').pop()} đến ${fmtFullDate(to).split(', ').pop()}` +
                  `, cho <b>${data.devices}</b> thiết bị.` + (notes.length ? `<br><small>${notes.join('; ')}.</small>` : ''),
            icon: 'question', showCancelButton: true, confirmButtonText: 'Ghi ngay', cancelButtonText: 'Quay lại'
        });
        if (!confirm.isConfirmed) return;

        // Bước 2: ghi thật
        res = await fetchWithAuth(`${API_BASE_URL}/api/usage/bulk-fill`, { method: 'POST', body: JSON.stringify(body) });
        data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.message || 'Ghi hàng loạt thất bại.');
        showToast(data.message || 'Đã ghi hàng loạt.');
        await reloadDuHistory();
        const missing = duMissingDays();
        selectDuDate(missing.length ? missing[missing.length - 1] : du.today);
        closeDuBulk();
        refreshAfterUsageChange();
    } catch (error) {
        handleApiError(error, 'Ghi hàng loạt giờ sử dụng');
    } finally {
        applyBtn.disabled = false;
    }
}

duBulkEl('duBulkToggle').addEventListener('click', openDuBulk);
duBulkEl('duBulkCancel').addEventListener('click', closeDuBulk);
duBulkEl('duBulkApply').addEventListener('click', applyDuBulk);
duBulkEl('duBulkRange').addEventListener('input', () => { duBulkEl('duBulkReadout').textContent = `${duBulkEl('duBulkRange').value} giờ`; });
document.querySelector('.du-bulk-quick').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-h]');
    if (!btn) return;
    duBulkEl('duBulkRange').value = btn.dataset.h;
    duBulkEl('duBulkReadout').textContent = `${btn.dataset.h} giờ`;
});
document.querySelector('.du-bulk-chips').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-range]');
    if (!btn) return;
    const yesterday = addDaysStr(du.today, -1);
    const clampFrom = (d) => (d < du.goLive ? du.goLive : d);
    let from, to;
    if (btn.dataset.range === 'month') {
        from = clampFrom(`${du.month}-01`);
        const [y, m] = du.month.split('-').map(Number);
        const last = `${du.month}-${String(new Date(Date.UTC(y, m, 0)).getUTCDate()).padStart(2, '0')}`;
        to = last > du.today ? du.today : last;
    } else if (btn.dataset.range === 'all') {
        from = du.goLive; to = yesterday;
    } else {
        from = clampFrom(addDaysStr(du.today, -30)); to = yesterday;
    }
    duBulkEl('duBulkFrom').value = from; duBulkEl('duBulkTo').value = to;
});

        // Dán hàm này vào cuối thẻ script
function renderUsageLogHistory(logs) {
    const logBody = document.getElementById('usage-log-tbody');
    if (!logBody) return; 
    logBody.innerHTML = '';

    if (!Array.isArray(logs) || logs.length === 0) {
        logBody.innerHTML = '<tr><td colspan="5" style="text-align:center;">Chưa có nhật ký sử dụng.</td></tr>';
        return;
    }

    const statusMap = {
        operational: 'Hoạt động tốt',
        minor_issue: 'Có vấn đề nhỏ',
        not_in_use: 'Không sử dụng'
    };

    logs.forEach(log => {
        const row = document.createElement('tr');
        const weekText = log.weekStart ? fmtWeekLabel(log.weekStart) : '';
        row.innerHTML = `
            <td>${weekText}${log.isBackfill ? '<span class="backfill-tag" title="Khoa ghi bù sau khi tuần này đã kết thúc">Ghi bù</span>' : ''}</td>
            <td>${new Date(log.createdAt).toLocaleDateString('vi-VN')}</td>
            <td>${escapeHtml(log.loggedBy)}</td>
            <td>${escapeHtml(statusMap[log.status] || log.status)}</td>
            <td>${escapeHtml(log.notes || '')}</td>
        `;
        logBody.appendChild(row);
    });
}

          // LOGIC CHO DASHBOARD CỦA USER
// ========================================================


async function renderUserDashboard() {
    try {
        const response = await fetchWithAuth(`${API_BASE_URL}/api/dashboards/user`);
        if (!response.ok) throw new Error("Không thể tải dữ liệu dashboard.");
        const data = await response.json();

        // Cập nhật thẻ KPI
        document.getElementById('user-total-equipment').textContent = data.totalEquipment || 0;
        document.getElementById('user-attention-equipment').textContent = data.incidentsInProgressCount || 0;
        document.getElementById('user-active-equipment').textContent = data.equipmentStatusStats.active || 0;

        // Vẽ biểu đồ
        renderUserEquipmentChart(data.equipmentStatusStats);

        // Hiển thị lịch bảo trì
        renderUserUpcomingMaintenance(data.upcomingMaintenance);

    } catch (error) {
        handleApiError(error, "Tải dữ liệu Dashboard");
    }
}

function renderUserEquipmentChart(stats) {
    const ctx = document.getElementById('userEquipmentStatusChart').getContext('2d');
    const chartData = {
        labels: ['Hoạt động', 'Bảo trì', 'Ngừng hoạt động'],
        datasets: [{
            data: [stats.active || 0, stats.maintenance || 0, stats.inactive || 0],
            backgroundColor: ['#16a34a', '#d97706', '#dc2626'],
            borderColor: '#fff',
            borderWidth: 2,
            hoverOffset: 6
        }]
    };
    if (userChartInstance) { userChartInstance.destroy(); }
    userChartInstance = new Chart(ctx, {
        type: 'pie', data: chartData,
        options: {
            responsive: true,
            maintainAspectRatio: true,
            plugins: {
                legend: { position: 'bottom', labels: { usePointStyle: true, pointStyle: 'circle', padding: 16, font: { family: "'Roboto', system-ui, sans-serif", size: 12.5 }, color: '#5b6472' } },
                tooltip: { backgroundColor: '#1e293b', padding: 10, cornerRadius: 8 }
            }
        }
    });
}

function renderUserUpcomingMaintenance(schedules) {
    const listElement = document.getElementById('userUpcomingMaintenanceList');
    listElement.innerHTML = '';
    if (!schedules || schedules.length === 0) {
        listElement.innerHTML = '<li style="padding: 10px;">Không có lịch bảo trì nào sắp tới.</li>';
        return;
    }
    schedules.forEach(item => {
        const li = document.createElement('li');
        li.style.borderBottom = '1px solid #eee';
        li.style.padding = '12px 5px';
        li.innerHTML = `
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <span style="font-weight: 500;">${item.equipmentName}</span>
                <span style="font-size: 14px; color: #555;">${new Date(item.scheduleDate).toLocaleDateString('vi-VN')}</span>
            </div>
        `;
        listElement.appendChild(li);
    });
}

// Gắn sự kiện cho nút Báo hỏng nhanh
dom.userReportIncidentBtn.addEventListener('click', () => {
    switchView('incidents');
});     

// ========================================================
// LOGIC CHO QUẢN LÝ TÀI LIỆU
// ========================================================

function renderDocumentList(documents) {
    const tableBody = document.getElementById('document-list-tbody');
    tableBody.innerHTML = '';
    if (!documents || documents.length === 0) {
        tableBody.innerHTML = `<tr><td colspan="4" style="text-align: center;">Chưa có tài liệu nào.</td></tr>`;
        return;
    }

    const typeMap = { contract: 'Hợp đồng', co: 'CO', cq: 'CQ', inspection: 'Kiểm định', other: 'Khác' };
    documents.forEach(doc => {
        const row = document.createElement('tr');
        row.innerHTML = `
            <td>${typeMap[doc.documentType] || 'Không rõ'}</td>
            <td><a href="${doc.fileUrl}" target="_blank" title="Mở file">${doc.fileName} <i class="fas fa-external-link-alt" style="font-size: 12px;"></i></a></td>
            <td>${new Date(doc.createdAt).toLocaleDateString('vi-VN')}</td>
            <td class="action-btn-group">
                <button class="delete-btn doc-delete-btn" data-id="${doc._id}"><i class="fas fa-trash"></i></button>
            </td>
        `;
        tableBody.appendChild(row);
    });
}

async function handleDocumentUpload(e) {
    e.preventDefault();
    const equipmentId = document.getElementById('doc-equipment-id').value;
    const documentType = document.getElementById('documentType').value;
    const fileInput = document.getElementById('documentFile');

    if (!fileInput.files[0]) {
        Swal.fire('Lỗi', 'Vui lòng chọn một file để tải lên.', 'warning');
        return;
    }

    const formData = new FormData();
    formData.append('document', fileInput.files[0]);
    formData.append('documentType', documentType);
    
    Swal.fire({ title: 'Đang tải lên...', allowOutsideClick: false, didOpen: () => { Swal.showLoading() } });

    try {
        // Lưu ý: fetchWithAuth cần được điều chỉnh để không tự set 'Content-Type' cho FormData
        const token = getToken();
        const headers = {};
        if (token) { headers['Authorization'] = `Bearer ${token}`; }

        const response = await fetch(`${API_BASE_URL}/api/documents/upload/${equipmentId}`, {
            method: 'POST',
            headers: headers, // Không có 'Content-Type'
            body: formData,
        });

        if (response.status === 401 || response.status === 403) { logout(); throw new Error('Phiên đăng nhập hết hạn.'); }
        
        const result = await response.json();
        if (!response.ok) throw new Error(result.message);

        Swal.fire('Thành công', 'Tải tài liệu lên thành công!', 'success');
        fileInput.value = ''; // Reset input
        // Tải lại danh sách tài liệu
        const newDocsResponse = await fetchWithAuth(`${API_BASE_URL}/api/documents/${equipmentId}`);
        const newDocs = await newDocsResponse.json();
        renderDocumentList(newDocs);

    } catch (error) {
        handleApiError(error, "Tải tài liệu");
    }
}

function handleDocumentDelete(e) {
    const deleteBtn = e.target.closest('.doc-delete-btn');
    if (!deleteBtn) return;

    const documentId = deleteBtn.dataset.id;
    const equipmentId = document.getElementById('doc-equipment-id').value;

    Swal.fire({
        title: 'Bạn chắc chắn muốn xóa?',
        text: "Tài liệu này sẽ bị xóa vĩnh viễn cả trên server!",
        icon: 'warning',
        showCancelButton: true,
        confirmButtonColor: '#d33',
        confirmButtonText: 'Vâng, xóa nó!',
        cancelButtonText: 'Hủy'
    }).then(async (result) => {
        if (result.isConfirmed) {
            try {
                await fetchWithAuth(`${API_BASE_URL}/api/documents/${documentId}`, { method: 'DELETE' });
                Swal.fire('Đã xóa!', 'Tài liệu đã được xóa.', 'success');
                // Tải lại danh sách tài liệu
                const newDocsResponse = await fetchWithAuth(`${API_BASE_URL}/api/documents/${equipmentId}`);
                const newDocs = await newDocsResponse.json();
                renderDocumentList(newDocs);
            } catch (error) {
                handleApiError(error, "Xóa tài liệu");
            }
        }
    });
}

document.getElementById('globalSearchCheckbox').addEventListener('change', (e) => {
    const isGlobal = e.target.checked;
    if (isGlobal) {
        dom.searchInput.placeholder = "Tìm kiếm trên toàn bộ các khoa...";
    } else {
        dom.searchInput.placeholder = "Tìm kiếm trong khoa hiện tại...";
    }
    // Tự động tìm kiếm lại khi tick/bỏ tick checkbox
    if (dom.searchInput.value.trim().length > 0) {
        dom.searchInput.dispatchEvent(new Event('input'));
    }
});

// Hàm này sẽ được gọi khi đăng nhập để ẩn checkbox cho user thường
function updateUserUIByRole() {
    if (userProfile.role === 'user') {
        document.getElementById('search-scope-container').style.display = 'none';
    } else {
        document.getElementById('search-scope-container').style.display = 'flex';
    }
}

// --- LOGIC QUẢN LÝ KỸ SƯ ---
    async function renderTechniciansView() {
        try {
            const response = await fetchWithAuth(`${API_BASE_URL}/api/technicians`);
            const techs = await response.json();
            const tbody = document.getElementById('technicians-table-body');
            tbody.innerHTML = '';
            
            if (techs.length === 0) {
                tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;">Chưa có kỹ sư nào.</td></tr>';
                return;
            }

            techs.forEach(t => {
                const avatarUrl = t.avatar || 'https://via.placeholder.com/40?text=KS';
                const row = document.createElement('tr');
                row.innerHTML = `
                    <td><img src="${avatarUrl}" style="width: 40px; height: 40px; border-radius: 50%; object-fit: cover;"></td>
                    <td style="font-weight: 500;">${t.fullName}</td>
                    <td>${t.username}</td>
                    <td>${new Date(t.createdAt).toLocaleDateString('vi-VN')}</td>
                    <td style="text-align: center;"><button class="delete-btn" onclick="deleteUser('${t._id}', 'technician')"><i class="fas fa-trash"></i></button></td>
                `;
                tbody.appendChild(row);
            });
        } catch (e) { handleApiError(e, 'Tải danh sách kỹ sư'); }
    }

    // Xử lý Modal Thêm Kỹ sư
    const techModal = document.getElementById('technicianModal');
    document.getElementById('addTechnicianBtn').addEventListener('click', () => {
        document.getElementById('technicianForm').reset();
        document.getElementById('avatarPreview').src = '#';
        document.getElementById('avatarPreview').style.display = 'none';
        techModal.style.display = 'flex';
    });
    document.getElementById('closeTechnicianModalBtn').addEventListener('click', () => techModal.style.display = 'none');
    document.getElementById('cancelTechBtn').addEventListener('click', () => techModal.style.display = 'none');
    
    // Upload Avatar Preview
    document.getElementById('avatarUpload').addEventListener('click', () => document.getElementById('avatarInput').click());
    document.getElementById('avatarInput').addEventListener('change', function() {
        if(this.files && this.files[0]) {
            const reader = new FileReader();
            reader.onload = (e) => {
                const img = document.getElementById('avatarPreview');
                img.src = e.target.result;
                img.style.display = 'block';
            };
            reader.readAsDataURL(this.files[0]);
        }
    });

    // Submit Thêm Kỹ sư
    document.getElementById('technicianForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const formData = new FormData();
        formData.append('username', document.getElementById('techUsername').value);
        formData.append('password', document.getElementById('techPassword').value);
        formData.append('fullName', document.getElementById('techFullName').value);
        const fileInput = document.getElementById('avatarInput');
        if (fileInput.files[0]) {
            formData.append('avatar', fileInput.files[0]);
        }

        Swal.fire({ title: 'Đang tạo hồ sơ...', didOpen: () => Swal.showLoading() });
        
        try {
            const token = getToken();
            const res = await fetch(`${API_BASE_URL}/api/technicians`, {
                method: 'POST',
                headers: { 'Authorization': `Bearer ${token}` }, // Không set Content-Type để browser tự làm
                body: formData
            });
            if(!res.ok) throw new Error((await res.json()).message);
            
            Swal.fire('Thành công', 'Đã thêm kỹ sư mới!', 'success');
            techModal.style.display = 'none';
            renderTechniciansView();
        } catch (err) { handleApiError(err, 'Thêm kỹ sư'); }
    });

    // --- LOGIC PHÂN CÔNG VIỆC (ASSIGNMENT) ---
    const assignModal = document.getElementById('assignTaskModal');
    
    // Hàm mở modal phân công (được gọi khi Admin bấm nút "Giao việc")
    async function openAssignModal(incidentId) {
        document.getElementById('assign-incident-id').value = incidentId;
        const select = document.getElementById('assignTechnicianSelect');
        select.innerHTML = '<option>Đang tải danh sách...</option>';
        assignModal.style.display = 'flex';

        try {
            const res = await fetchWithAuth(`${API_BASE_URL}/api/technicians`);
            const techs = await res.json();
            select.innerHTML = '<option value="">-- Chọn Kỹ sư --</option>';
            techs.forEach(t => {
                const opt = document.createElement('option');
                opt.value = t._id;
                opt.textContent = `${t.fullName} (${t.username})`;
                select.appendChild(opt);
            });
        } catch (e) { select.innerHTML = '<option>Lỗi tải danh sách</option>'; }
    }

    document.getElementById('closeAssignModalBtn').addEventListener('click', () => assignModal.style.display = 'none');
    document.getElementById('cancelAssignBtn').addEventListener('click', () => assignModal.style.display = 'none');

    // Submit Phân công
    document.getElementById('assignTaskForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const incidentId = document.getElementById('assign-incident-id').value;
        const techId = document.getElementById('assignTechnicianSelect').value;
        const notes = document.getElementById('assignNotes').value;

        try {
            await fetchWithAuth(`${API_BASE_URL}/api/incidents/assign/${incidentId}`, {
                method: 'PUT',
                body: JSON.stringify({ assignedToId: techId, notes: notes })
            });
            Swal.fire('Đã giao việc!', 'Kỹ sư đã nhận được thông báo.', 'success');
            assignModal.style.display = 'none';
            renderIncidentView(); // Reload lại bảng
        } catch (err) { handleApiError(err, 'Giao việc'); }
    });

    // --- CHATBOT LOGIC ---
    const CHAT_HISTORY_KEY = 'hospital_chat_history'; // Tên khóa lưu trữ

    // 1. Hàm khởi tạo: Tự động chạy khi web tải xong
    function initChat() {
        const history = localStorage.getItem(CHAT_HISTORY_KEY);
        const container = document.getElementById('chat-messages');
        
        if (history) {
            // Nếu có lịch sử cũ, xóa tin nhắn chào mặc định và tải lại
            container.innerHTML = ''; 
            const messages = JSON.parse(history);
            messages.forEach(msg => {
                addMessageToUI(msg.text, msg.sender, false);
            });
        }
    }

    function toggleChat() {
        const win = document.getElementById('chat-window');
        if (win.style.display === 'flex') {
            win.style.display = 'none';
        } else {
            win.style.display = 'flex';
            document.getElementById('chatInput').focus();
            // Cuộn xuống dưới cùng khi mở
            const container = document.getElementById('chat-messages');
            container.scrollTop = container.scrollHeight;
        }
    }

    function handleChatEnter(e) {
        if (e.key === 'Enter') sendMessage();
    }

    // Hàm xóa lịch sử
    function clearChatHistory() {
        if(confirm('Bạn có chắc muốn xóa toàn bộ đoạn chat cũ không?')) {
            localStorage.removeItem(CHAT_HISTORY_KEY);
            document.getElementById('chat-messages').innerHTML = 
                '<div class="message bot">Đã xóa lịch sử. Tôi có thể giúp gì cho bạn?</div>';
        }
    }

    // Hàm lưu tin nhắn vào LocalStorage
    function saveToHistory(text, sender) {
        let history = localStorage.getItem(CHAT_HISTORY_KEY);
        let messages = history ? JSON.parse(history) : [];
        
        // Giới hạn lưu 50 tin nhắn gần nhất để không bị nặng máy
        if (messages.length > 50) messages.shift(); 
        
        messages.push({ text: text, sender: sender });
        localStorage.setItem(CHAT_HISTORY_KEY, JSON.stringify(messages));
    }

    async function sendMessage() {
        const input = document.getElementById('chatInput');
        const msg = input.value.trim();
        if (!msg) return;

        // 1. Hiển thị & Lưu tin nhắn người dùng
        addMessageToUI(msg, 'user');
        saveToHistory(msg, 'user'); // <--- LƯU
        input.value = '';

        // 2. Hiển thị trạng thái đang nhập...
        const loadingId = addMessageToUI('Đang suy nghĩ...', 'bot', true);

        try {
            // 3. Gửi lên Server
            const res = await fetchWithAuth(`${API_BASE_URL}/api/chat`, {
                method: 'POST',
                body: JSON.stringify({ message: msg })
            });
            const data = await res.json();
            
            // 4. Xóa loading, hiện câu trả lời & Lưu
            document.getElementById(loadingId).remove();
            
            const botReply = data.reply || 'Xin lỗi, tôi không hiểu.';
            addMessageToUI(botReply, 'bot');
            saveToHistory(botReply, 'bot'); // <--- LƯU

        } catch (e) {
            if(document.getElementById(loadingId)) document.getElementById(loadingId).remove();
            addMessageToUI('Lỗi kết nối AI.', 'bot');
        }
    }

    // Hàm chỉ làm nhiệm vụ hiển thị (UI), tách biệt với logic lưu
    function addMessageToUI(text, sender, isLoading = false) {
        const div = document.createElement('div');
        div.className = `message ${sender}`;
        
        // Xử lý xuống dòng cho đẹp nếu AI trả về văn bản dài
        if (!isLoading) {
            div.innerHTML = text.replace(/\n/g, '<br>');
        } else {
            div.innerText = text;
        }

        if (isLoading) div.id = 'msg-loading-' + Date.now();
        
        const container = document.getElementById('chat-messages');
        container.appendChild(div);
        container.scrollTop = container.scrollHeight; 
        return div.id;
    }

    // --- QUAN TRỌNG: GẮN HÀM VÀO WINDOW & KHỞI CHẠY ---
    window.toggleChat = toggleChat;
    window.handleChatEnter = handleChatEnter;
    window.sendMessage = sendMessage;
    window.clearChatHistory = clearChatHistory;
    
    // Gọi hàm load lịch sử ngay khi script chạy
    initChat();


// =====================================================================
// NHÓM THIẾT BỊ (máy thở, máy gây mê, monitor, giường...)
// =====================================================================
let equipmentCategories = [];
let categoryMap = {};
const STATUS_TEXT = { active: 'Hoạt động', maintenance: 'Bảo trì', inactive: 'Ngừng HĐ' };

async function loadEquipmentCategories() {
    try {
        const res = await fetchWithAuth(`${API_BASE_URL}/api/equipment-categories`);
        if (!res.ok) return;
        equipmentCategories = await res.json();
        categoryMap = Object.fromEntries(equipmentCategories.map(c => [c.key, c]));
        const sel = document.getElementById('equipmentCategory');
        if (sel) {
            sel.innerHTML = '<option value="">Tự nhận diện theo tên</option>' +
                equipmentCategories.map(c => `<option value="${escapeHtml(c.key)}">${escapeHtml(c.label)}</option>`).join('');
        }
    } catch (e) { console.warn('Không tải được danh sách nhóm thiết bị', e); }
}
function categoryLabel(key) { return (categoryMap[key] || categoryMap.khac || { label: 'Khác' }).label; }
function categoryIcon(key) { return (categoryMap[key] || categoryMap.khac || { icon: 'fa-box' }).icon; }
function categoryTag(key) {
    if (!key || !equipmentCategories.length) return '';
    return `<span class="cat-tag"><i class="fas ${escapeHtml(categoryIcon(key))}"></i> ${escapeHtml(categoryLabel(key))}</span>`;
}

// Ẩn/hiện các nút theo vai trò (trước đây Khoa vẫn thấy nút "Thêm thiết bị", "Nhập Excel" dù không dùng được)
function applyRoleVisibility() {
    const isAdmin = userProfile.role === 'admin';
    const canLogUsage = userProfile.role === 'admin' || userProfile.role === 'user';
    ['addEquipmentBtn', 'importExcelBtn'].forEach(id => { const el = document.getElementById(id); if (el) el.style.display = isAdmin ? '' : 'none'; });
    ['groupUsageOpenBtn', 'urGroupBtn'].forEach(id => { const el = document.getElementById(id); if (el) el.style.display = canLogUsage ? '' : 'none'; });
}

// Gợi ý nhóm đang tự nhận diện khi mở form sửa thiết bị
(function patchOpenModalHint() {
    const hint = document.getElementById('equipmentCategoryHint');
    const catSel = document.getElementById('equipmentCategory');
    if (!hint || !catSel) return;
    const update = (item) => {
        hint.textContent = (item && !item.category && item.categoryKey)
            ? `Đang tự nhận diện là: ${categoryLabel(item.categoryKey)}` : 'Để trống: hệ thống tự xếp nhóm theo tên thiết bị.';
    };
    dom.equipmentTableBody.addEventListener('click', (e) => {
        const btn = e.target.closest('.edit-btn');
        if (!btn) return;
        setTimeout(() => update(currentDisplayedData.find(i => i.serial === btn.dataset.serial)), 0);
    }, true);
    dom.addEquipmentBtn.addEventListener('click', () => update(null));
})();

// Danh sách khoa cho các ô chọn (admin/kỹ sư)
function fillDeptSelect(sel, { includeAll = false, value = '' } = {}) {
    const opts = Object.keys(departments).map(k => `<option value="${escapeHtml(k)}">${escapeHtml(departments[k])}</option>`);
    sel.innerHTML = (includeAll ? '<option value="all">Toàn viện (tất cả khoa)</option>' : '') + opts.join('');
    if (value && [...sel.options].some(o => o.value === value)) sel.value = value;
}
const fmtNum = (n) => Number(n || 0).toLocaleString('vi-VN', { maximumFractionDigits: 1 });
const fmtVNDate = (s) => s ? s.split('-').reverse().join('/') : '';

// =====================================================================
// 1) THỐNG KÊ THIẾT BỊ THEO NHÓM
// =====================================================================
let statsData = null;
let statsDetailCat = null;

async function renderStatsView() {
    const scopeSel = document.getElementById('statsScope');
    if (userProfile.role === 'user') {
        scopeSel.style.display = 'none';
    } else if (!scopeSel.options.length) {
        fillDeptSelect(scopeSel, { includeAll: true, value: 'all' });
    }
    await loadStats();
}

async function loadStats() {
    const scope = userProfile.role === 'user' ? '' : document.getElementById('statsScope').value;
    const grid = document.getElementById('statsGrid');
    grid.innerHTML = '<p class="st-empty">Đang tải thống kê...</p>';
    try {
        const res = await fetchWithAuth(`${API_BASE_URL}/api/stats/equipment?dept=${encodeURIComponent(scope || 'all')}`);
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.message || 'Không thể tải thống kê.');
        statsData = data;
        renderStatsOverall();
        renderStatsGrid();
        renderStatsMatrix();
    } catch (error) {
        grid.innerHTML = '';
        handleApiError(error, 'Tải thống kê thiết bị');
    }
}

function renderStatsOverall() {
    const o = statsData.overall;
    document.getElementById('statsSubtitle').innerHTML =
        `Phạm vi: <b>${escapeHtml(statsData.scopeName)}</b> — ${statsData.categories.length} nhóm thiết bị. Bấm vào từng nhóm để xem chi tiết theo loại máy, theo khoa và danh sách thiết bị.`;
    document.getElementById('statsOverall').innerHTML = `
        <div class="stat-card total"><h3>Tổng thiết bị</h3><div class="value">${fmtNum(o.total)}</div></div>
        <div class="stat-card active"><h3>Đang hoạt động</h3><div class="value">${fmtNum(o.active)}</div></div>
        <div class="stat-card maintenance"><h3>Bảo trì</h3><div class="value">${fmtNum(o.maintenance)}</div></div>
        <div class="stat-card inactive"><h3>Ngừng hoạt động</h3><div class="value">${fmtNum(o.inactive)}</div></div>`;
}

function statusBar(c) {
    const t = c.total || 1;
    const seg = (cls, n, label) => n ? `<span class="${cls}" style="width:${(n / t * 100).toFixed(2)}%" title="${label}: ${n}"></span>` : '';
    return `<div class="st-bar" role="img" aria-label="${c.active} hoạt động, ${c.maintenance} bảo trì, ${c.inactive} ngừng">${seg('ok', c.active, 'Hoạt động')}${seg('warn', c.maintenance, 'Bảo trì')}${seg('bad', c.inactive, 'Ngừng hoạt động')}</div>`;
}

function renderStatsGrid() {
    const grid = document.getElementById('statsGrid');
    const q = normalizeVN(document.getElementById('statsFilter').value.trim());
    const cats = statsData.categories.filter(c => !q || normalizeVN(c.label).includes(q) || c.models.some(m => normalizeVN(m.name).includes(q)));
    if (!cats.length) {
        grid.innerHTML = `<p class="st-empty">${statsData.overall.total ? 'Không có nhóm nào khớp từ khóa.' : 'Chưa có thiết bị nào.'}</p>`;
        return;
    }
    grid.innerHTML = cats.map(c => {
        const top = c.models.slice(0, 3).map(m => `<li><span>${escapeHtml(m.name)}</span><b>${m.total}</b></li>`).join('');
        const more = c.models.length > 3 ? `<li class="more">+ ${c.models.length - 3} loại khác</li>` : '';
        return `
        <button type="button" class="st-card${c.key === 'khac' ? ' other' : ''}" data-cat="${escapeHtml(c.key)}">
            <div class="st-card-head"><span class="st-ico"><i class="fas ${escapeHtml(c.icon)}"></i></span><span class="st-name">${escapeHtml(c.label)}</span></div>
            <div class="st-total">${fmtNum(c.total)} <small>thiết bị</small></div>
            ${statusBar(c)}
            <div class="st-counts"><span><i class="st-dot ok"></i>${c.active} hoạt động</span><span><i class="st-dot warn"></i>${c.maintenance} bảo trì</span><span><i class="st-dot bad"></i>${c.inactive} ngừng</span></div>
            <ul class="st-models">${top}${more}</ul>
        </button>`;
    }).join('');
}

function renderStatsMatrix() {
    const sec = document.getElementById('statsMatrixSection');
    const table = document.getElementById('statsMatrix');
    if (statsData.scope !== 'all' || statsData.byDepartment.length < 2) { sec.style.display = 'none'; return; }
    sec.style.display = '';
    const cats = statsData.categories;
    const head = `<thead><tr><th class="sticky">Khoa / Phòng</th>${cats.map(c => `<th title="${escapeHtml(c.label)}"><i class="fas ${escapeHtml(c.icon)}"></i><span>${escapeHtml(c.label)}</span></th>`).join('')}<th>Tổng</th></tr></thead>`;
    const max = Math.max(1, ...statsData.byDepartment.flatMap(d => Object.values(d.categories)));
    const rows = statsData.byDepartment.map(d => `<tr><th class="sticky">${escapeHtml(d.name)}</th>${cats.map(c => {
        const n = d.categories[c.key] || 0;
        return n ? `<td><button type="button" class="st-cell" data-cat="${escapeHtml(c.key)}" data-dept="${escapeHtml(d.key)}" style="--a:${(0.08 + 0.5 * n / max).toFixed(2)}">${n}</button></td>` : '<td class="zero"></td>';
    }).join('')}<td class="tot">${d.total}</td></tr>`).join('');
    const foot = `<tfoot><tr><th class="sticky">Toàn viện</th>${cats.map(c => `<td class="tot">${c.total}</td>`).join('')}<td class="tot">${statsData.overall.total}</td></tr></tfoot>`;
    table.innerHTML = head + '<tbody>' + rows + '</tbody>' + foot;
}

function openStatsDetail(catKey, tab = 'models', deptKey = null) {
    const c = statsData.categories.find(x => x.key === catKey);
    if (!c) return;
    statsDetailCat = { ...c, deptFilter: deptKey };
    document.getElementById('statsDetailTitle').innerHTML = `<i class="fas ${escapeHtml(c.icon)}"></i> ${escapeHtml(c.label)} — ${fmtNum(c.total)} thiết bị`;
    document.querySelector('#statsDetailTabs [data-tab="depts"]').style.display = statsData.scope === 'all' ? '' : 'none';
    document.getElementById('statsDetailModal').style.display = 'flex';
    showStatsDetailTab(tab);
}

async function showStatsDetailTab(tab) {
    const c = statsDetailCat;
    document.querySelectorAll('#statsDetailTabs button').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    const body = document.getElementById('statsDetailBody');
    if (tab === 'models') {
        body.innerHTML = `<div class="table-scroll"><table class="ur-table"><thead><tr><th>Tên / loại thiết bị</th><th>Hãng</th><th class="num">Tổng</th><th class="num">Hoạt động</th><th class="num">Bảo trì</th><th class="num">Ngừng</th></tr></thead><tbody>${
            c.models.map(m => `<tr><td>${escapeHtml(m.name)}</td><td>${escapeHtml(m.manufacturers.join(', ') || '—')}</td><td class="num"><b>${m.total}</b></td><td class="num">${m.active}</td><td class="num">${m.maintenance}</td><td class="num">${m.inactive}</td></tr>`).join('')
        }</tbody></table></div>`;
    } else if (tab === 'depts') {
        body.innerHTML = `<div class="table-scroll"><table class="ur-table"><thead><tr><th>Khoa / Phòng</th><th class="num">Số thiết bị</th></tr></thead><tbody>${
            c.departments.map(d => `<tr><td>${escapeHtml(d.name)}</td><td class="num"><b>${d.total}</b></td></tr>`).join('')
        }</tbody></table></div>`;
    } else {
        body.innerHTML = '<p class="st-empty">Đang tải danh sách...</p>';
        try {
            const scope = c.deptFilter || (userProfile.role === 'user' ? '' : statsData.scope);
            const res = await fetchWithAuth(`${API_BASE_URL}/api/stats/equipment/items?dept=${encodeURIComponent(scope || 'all')}&category=${encodeURIComponent(c.key)}`);
            const items = await res.json().catch(() => []);
            if (!res.ok) throw new Error(items.message || 'Không tải được danh sách.');
            const isAdmin = userProfile.role === 'admin';
            const catOptions = (cur, auto) => `<option value=""${auto ? ' selected' : ''}>Tự nhận diện</option>` +
                equipmentCategories.map(k => `<option value="${escapeHtml(k.key)}"${!auto && k.key === cur ? ' selected' : ''}>${escapeHtml(k.label)}</option>`).join('');
            body.innerHTML = (c.deptFilter ? `<p class="st-hint">Đang lọc theo: <b>${escapeHtml(departments[c.deptFilter] || c.deptFilter)}</b></p>` : '') +
                (isAdmin ? '<p class="st-hint">Admin có thể đổi nhóm của từng thiết bị ngay tại cột "Nhóm" nếu hệ thống xếp chưa đúng.</p>' : '') +
                `<div class="table-scroll"><table class="ur-table"><thead><tr><th>Thiết bị</th><th>Serial</th>${scope === 'all' || !scope && userProfile.role !== 'user' ? '<th>Khoa</th>' : ''}<th>Tình trạng</th>${isAdmin ? '<th>Nhóm</th>' : ''}</tr></thead><tbody>${
                    items.map(it => `<tr><td>${escapeHtml(it.name)}</td><td>${escapeHtml(it.serial)}</td>${scope === 'all' || !scope && userProfile.role !== 'user' ? `<td>${escapeHtml(it.departmentName)}</td>` : ''}<td><span class="status ${escapeHtml(it.status)}">${STATUS_TEXT[it.status] || 'Không rõ'}</span></td>${
                        isAdmin ? `<td><select class="st-cat-select" data-id="${escapeHtml(it._id)}">${catOptions(it.categoryKey, it.categoryAuto)}</select></td>` : ''}</tr>`).join('') || '<tr><td colspan="5" style="text-align:center">Không có thiết bị.</td></tr>'
                }</tbody></table></div>`;
        } catch (error) {
            body.innerHTML = '';
            handleApiError(error, 'Tải danh sách thiết bị');
        }
    }
}

document.getElementById('statsScope').addEventListener('change', loadStats);
document.getElementById('statsFilter').addEventListener('input', () => { if (statsData) renderStatsGrid(); });
document.getElementById('statsGrid').addEventListener('click', (e) => {
    const card = e.target.closest('.st-card');
    if (card) openStatsDetail(card.dataset.cat);
});
document.getElementById('statsMatrix').addEventListener('click', (e) => {
    const cell = e.target.closest('.st-cell');
    if (cell) openStatsDetail(cell.dataset.cat, 'items', cell.dataset.dept);
});
document.getElementById('statsDetailTabs').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-tab]');
    if (b) showStatsDetailTab(b.dataset.tab);
});
document.getElementById('statsDetailBody').addEventListener('change', async (e) => {
    const sel = e.target.closest('.st-cat-select');
    if (!sel) return;
    sel.disabled = true;
    try {
        const res = await fetchWithAuth(`${API_BASE_URL}/api/equipment-category/${sel.dataset.id}`, { method: 'PUT', body: JSON.stringify({ category: sel.value }) });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.message || 'Không đổi được nhóm.');
        showToast(data.message);
        statsNeedsReload = true;
    } catch (error) {
        handleApiError(error, 'Đổi nhóm thiết bị');
    } finally { sel.disabled = false; }
});
let statsNeedsReload = false;
function closeStatsDetail() {
    document.getElementById('statsDetailModal').style.display = 'none';
    if (statsNeedsReload) { statsNeedsReload = false; loadStats(); }
}
document.getElementById('closeStatsDetailBtn').addEventListener('click', closeStatsDetail);
document.getElementById('statsDetailModal').addEventListener('click', (e) => { if (e.target.id === 'statsDetailModal') closeStatsDetail(); });

document.getElementById('statsExportBtn').addEventListener('click', () => {
    if (!statsData) return;
    const wb = XLSX.utils.book_new();
    const autoWidth = (rows) => Object.keys(rows[0] || {}).map(h => ({ wch: Math.min(60, Math.max(h.length, ...rows.map(r => String(r[h] ?? '').length)) + 2) }));
    const addSheet = (rows, name) => { if (!rows.length) return; const ws = XLSX.utils.json_to_sheet(rows); ws['!cols'] = autoWidth(rows); XLSX.utils.book_append_sheet(wb, ws, name); };
    addSheet(statsData.categories.map(c => ({ 'Nhóm thiết bị': c.label, 'Tổng': c.total, 'Hoạt động': c.active, 'Bảo trì': c.maintenance, 'Ngừng hoạt động': c.inactive })), 'Theo nhóm');
    addSheet(statsData.categories.flatMap(c => c.models.map(m => ({ 'Nhóm thiết bị': c.label, 'Tên / loại thiết bị': m.name, 'Hãng': m.manufacturers.join(', '), 'Tổng': m.total, 'Hoạt động': m.active, 'Bảo trì': m.maintenance, 'Ngừng hoạt động': m.inactive }))), 'Theo loại máy');
    if (statsData.scope === 'all') {
        addSheet(statsData.byDepartment.map(d => {
            const row = { 'Khoa / Phòng': d.name };
            statsData.categories.forEach(c => { row[c.label] = d.categories[c.key] || 0; });
            row['Tổng'] = d.total;
            return row;
        }), 'Khoa x Nhóm');
    }
    const name = normalizeVN(statsData.scopeName).replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    XLSX.writeFile(wb, `Thong-ke-thiet-bi_${name}_${vnTodayStr()}.xlsx`);
});

// =====================================================================
// 2) GHI GIỜ SỬ DỤNG THEO NHÓM (có ngoại trừ / giờ riêng từng máy)
// =====================================================================
const gu = { items: [], dept: null, mode: 'one', loadedDate: null };

function guDateRange() {
    if (gu.mode === 'one') { const d = document.getElementById('guDate').value; return { from: d, to: d }; }
    return { from: document.getElementById('guFrom').value, to: document.getElementById('guTo').value };
}

async function openGroupUsageModal(presetCategory) {
    if (userProfile.role !== 'user' && userProfile.role !== 'admin') return;
    const today = vnTodayStr();
    const deptSel = document.getElementById('guDept');
    if (userProfile.role === 'user') {
        document.getElementById('guDeptWrap').style.display = 'none';
        gu.dept = userProfile.departmentKey;
    } else {
        fillDeptSelect(deptSel, { value: gu.dept || dom.departmentSelect.value });
        gu.dept = deptSel.value;
    }
    ['guDate', 'guFrom', 'guTo'].forEach(id => { const el = document.getElementById(id); el.max = today; if (userProfile.role !== 'admin') el.min = GO_LIVE_DATE; });
    document.getElementById('guDate').value = today;
    document.getElementById('guFrom').value = addDaysStr(today, -6);
    document.getElementById('guTo').value = addDaysStr(today, -1) < GO_LIVE_DATE ? today : addDaysStr(today, -1);
    document.getElementById('guOverwrite').checked = false;
    setGuMode('one');
    document.getElementById('groupUsageModal').style.display = 'flex';
    await loadGroupItems(presetCategory);
}

async function loadGroupItems(presetCategory) {
    const list = document.getElementById('guList');
    list.innerHTML = '<p class="st-empty">Đang tải thiết bị...</p>';
    const date = gu.mode === 'one' ? document.getElementById('guDate').value : vnTodayStr();
    try {
        const res = await fetchWithAuth(`${API_BASE_URL}/api/usage/day?dept=${encodeURIComponent(gu.dept)}&date=${date}`);
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.message || 'Không tải được thiết bị.');
        const keepCat = presetCategory || document.getElementById('guCategory').value;
        gu.items = data.items.map(it => ({ ...it, checked: !it.locked, custom: '' }));
        gu.loadedDate = data.date;
        // Ô chọn nhóm: chỉ các nhóm khoa đang có, kèm số máy
        const counts = {};
        gu.items.forEach(it => { counts[it.categoryKey] = (counts[it.categoryKey] || 0) + 1; });
        const catSel = document.getElementById('guCategory');
        const ordered = equipmentCategories.filter(c => counts[c.key]);
        catSel.innerHTML = ordered.map(c => `<option value="${escapeHtml(c.key)}">${escapeHtml(c.label)} (${counts[c.key]} máy)</option>`).join('') +
            `<option value="all">Tất cả thiết bị của khoa (${gu.items.length} máy)</option>`;
        if ([...catSel.options].some(o => o.value === keepCat)) catSel.value = keepCat;
        renderGroupList();
    } catch (error) {
        list.innerHTML = '';
        handleApiError(error, 'Tải thiết bị theo nhóm');
    }
}

function guVisibleItems() {
    const cat = document.getElementById('guCategory').value;
    return gu.items.filter(it => cat === 'all' || it.categoryKey === cat);
}

function renderGroupList() {
    const list = document.getElementById('guList');
    const items = guVisibleItems();
    const common = Number(document.getElementById('guRange').value);
    const oneDay = gu.mode === 'one';
    if (!items.length) { list.innerHTML = '<p class="st-empty">Khoa chưa có thiết bị trong nhóm này.</p>'; updateGroupCounter(); return; }
    list.innerHTML = `<table class="gu-table"><thead><tr><th class="c">Ghi</th><th>Thiết bị</th>${oneDay ? `<th class="num" title="Số giờ đã ghi ngày ${escapeHtml(fmtVNDate(gu.loadedDate))}">Đã ghi</th>` : ''}<th class="num">Giờ riêng</th></tr></thead><tbody>${
        items.map(it => {
            const idx = gu.items.indexOf(it);
            const disabled = it.locked ? ' disabled' : '';
            const existing = it.hours === null ? '<span class="muted">Chưa ghi</span>' : `<b>${fmtNum(it.hours)}h</b>${it.estimated ? ' <span class="est-tag" title="Số ước tính, sẽ được thay khi Khoa ghi">ước tính</span>' : (it.backfilled ? ' <span class="backfill-tag">bù</span>' : '')}`;
            return `<tr class="${it.locked ? 'locked' : (!it.checked ? 'excluded' : '')}">
                <td class="c"><input type="checkbox" class="gu-check" data-i="${idx}"${it.checked ? ' checked' : ''}${disabled} aria-label="Ghi cho ${escapeHtml(it.name)}"></td>
                <td><div class="gu-name">${escapeHtml(it.name)}</div><div class="gu-sub">${escapeHtml(it.serial)}${it.locked ? ' · <i class="fas fa-lock"></i> Ngừng hoạt động – tạm khóa' : ''}${it.beforeCreation && oneDay ? ' · thêm vào hệ thống sau ngày này' : ''}</div></td>
                ${oneDay ? `<td class="num">${existing}</td>` : ''}
                <td class="num"><input type="number" class="gu-custom" data-i="${idx}" min="0" max="24" step="0.5" placeholder="${common}" value="${escapeHtml(it.custom)}"${disabled || (!it.checked ? ' disabled' : '')} aria-label="Giờ riêng cho ${escapeHtml(it.name)}"></td>
            </tr>`;
        }).join('')
    }</tbody></table>`;
    updateGroupCounter();
}

function updateGroupCounter() {
    const items = guVisibleItems().filter(it => !it.locked);
    const chosen = items.filter(it => it.checked);
    const custom = chosen.filter(it => it.custom !== '').length;
    const excluded = items.length - chosen.length;
    document.getElementById('guCheckAll').checked = items.length > 0 && excluded === 0;
    const when = gu.mode === 'one' ? `Ngày ${fmtVNDate(document.getElementById('guDate').value)} — ` : '';
    document.getElementById('guCounter').innerHTML = `${when}${when ? 's' : 'S'}ẽ ghi <b>${chosen.length}</b>/${items.length} máy` +
        (excluded ? ` · <span class="bad">${excluded} ngoại trừ</span>` : '') + (custom ? ` · <span class="hl">${custom} giờ riêng</span>` : '');
    document.getElementById('guSaveBtn').disabled = chosen.length === 0;
}

function setGuMode(mode) {
    gu.mode = mode;
    document.querySelectorAll('#guWhenSeg button').forEach(b => b.classList.toggle('active', b.dataset.w === mode));
    document.querySelectorAll('.gu-one').forEach(el => { el.style.display = mode === 'one' ? '' : 'none'; });
    document.querySelectorAll('.gu-range').forEach(el => { el.style.display = mode === 'range' ? '' : 'none'; });
}

async function saveGroupUsage() {
    const { from, to } = guDateRange();
    if (!from || !to) { Swal.fire('Chưa chọn ngày', 'Vui lòng chọn ngày cần ghi.', 'warning'); return; }
    if (from > to) { Swal.fire('Khoảng ngày chưa đúng', '"Từ ngày" phải trước hoặc bằng "Đến ngày".', 'warning'); return; }
    const common = Number(document.getElementById('guRange').value);
    const chosen = guVisibleItems().filter(it => it.checked && !it.locked);
    for (const it of chosen) {
        if (it.custom !== '' && !(Number(it.custom) >= 0 && Number(it.custom) <= 24)) {
            Swal.fire('Giờ riêng không hợp lệ', `"${it.name}": số giờ phải từ 0 đến 24.`, 'warning'); return;
        }
    }
    const body = {
        dept: gu.dept, from, to, mode: gu.mode === 'one' ? 'all' : document.getElementById('guMode').value,
        overwrite: document.getElementById('guOverwrite').checked,
        entries: chosen.map(it => it.custom !== '' ? { equipmentId: it._id, hours: Number(it.custom), overwrite: true } : { equipmentId: it._id, hours: common })
    };
    const btn = document.getElementById('guSaveBtn');
    btn.disabled = true;
    try {
        let res = await fetchWithAuth(`${API_BASE_URL}/api/usage/group-fill`, { method: 'POST', body: JSON.stringify({ ...body, dryRun: true }) });
        let data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.message || 'Không thể xem trước.');
        if (data.daysWritten === 0) {
            Swal.fire('Không có gì cần ghi', 'Các máy đã chọn đều đã có số liệu trong thời gian này. Muốn thay số cũ, hãy tích "Ghi đè" hoặc nhập giờ riêng.', 'info');
            return;
        }
        const customCount = chosen.filter(it => it.custom !== '').length;
        const excluded = guVisibleItems().filter(it => !it.locked && !it.checked).length;
        const when = from === to ? `ngày <b>${fmtVNDate(from)}</b>` : `từ <b>${fmtVNDate(from)}</b> đến <b>${fmtVNDate(to)}</b>`;
        const notes = [];
        if (excluded) notes.push(`${excluded} máy ngoại trừ (không ghi)`);
        if (customCount) notes.push(`${customCount} máy dùng giờ riêng`);
        if (data.skippedExisting) notes.push(`${data.skippedExisting} ô đã có số liệu được giữ nguyên`);
        if (data.overwrittenDays) notes.push(`<b>${data.overwrittenDays}</b> ô đã có số liệu sẽ bị ghi đè`);
        if (data.replacedEstimates) notes.push(`${data.replacedEstimates} ô đang là số ƯỚC TÍNH sẽ được thay bằng số liệu thực tế`);
        if (data.skippedBeforeCreation) notes.push(`${data.skippedBeforeCreation} ô trước ngày thiết bị được thêm vào hệ thống bỏ qua`);
        const confirm = await Swal.fire({
            title: 'Xác nhận ghi theo nhóm?',
            html: `Ghi <b>${data.daysWritten}</b> lượt cho <b>${data.devices}</b> máy, ${when}. Giờ chung: <b>${common} giờ</b>/máy/ngày.` +
                (notes.length ? `<br><small>${notes.join('; ')}.</small>` : ''),
            icon: 'question', showCancelButton: true, confirmButtonText: 'Lưu', cancelButtonText: 'Quay lại'
        });
        if (!confirm.isConfirmed) return;
        res = await fetchWithAuth(`${API_BASE_URL}/api/usage/group-fill`, { method: 'POST', body: JSON.stringify(body) });
        data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.message || 'Ghi theo nhóm thất bại.');
        showToast(data.message || 'Đã ghi giờ sử dụng theo nhóm.');
        if (gu.mode === 'one') await loadGroupItems(); // cập nhật cột "Đã ghi"
        if (typeof refreshAfterUsageChange === 'function') refreshAfterUsageChange();
        if (dom.usageReportView.style.display === 'block' && urLast) runUsageReport();
    } catch (error) {
        handleApiError(error, 'Ghi giờ theo nhóm');
    } finally {
        updateGroupCounter();
    }
}

function closeGroupUsage() { document.getElementById('groupUsageModal').style.display = 'none'; }
document.getElementById('groupUsageOpenBtn').addEventListener('click', () => openGroupUsageModal());
document.getElementById('urGroupBtn').addEventListener('click', () => {
    if (userProfile.role === 'admin') { const d = document.getElementById('urDept').value; if (d && d !== 'all') gu.dept = d; }
    openGroupUsageModal(document.getElementById('urCategory').value !== 'all' ? document.getElementById('urCategory').value : undefined);
});
document.getElementById('closeGroupUsageBtn').addEventListener('click', closeGroupUsage);
document.getElementById('guCancelBtn').addEventListener('click', closeGroupUsage);
document.getElementById('groupUsageModal').addEventListener('click', (e) => { if (e.target.id === 'groupUsageModal') closeGroupUsage(); });
document.getElementById('guSaveBtn').addEventListener('click', saveGroupUsage);
document.getElementById('guDept').addEventListener('change', (e) => { gu.dept = e.target.value; loadGroupItems(); });
document.getElementById('guCategory').addEventListener('change', renderGroupList);
document.getElementById('guDate').addEventListener('change', () => loadGroupItems());
document.getElementById('guWhenSeg').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-w]');
    if (!b) return;
    setGuMode(b.dataset.w);
    if (b.dataset.w === 'one') loadGroupItems(); else renderGroupList();
});
const setGuHours = (h) => {
    document.getElementById('guRange').value = h;
    document.getElementById('guReadout').textContent = `${h} giờ`;
    document.querySelectorAll('#guList .gu-custom').forEach(inp => { inp.placeholder = h; });
};
document.getElementById('guRange').addEventListener('input', (e) => setGuHours(e.target.value));
document.querySelector('.gu-quick').addEventListener('click', (e) => { const b = e.target.closest('button[data-h]'); if (b) setGuHours(b.dataset.h); });
document.getElementById('guCheckAll').addEventListener('change', (e) => {
    guVisibleItems().forEach(it => { if (!it.locked) it.checked = e.target.checked; });
    renderGroupList();
});
document.getElementById('guList').addEventListener('change', (e) => {
    const cb = e.target.closest('.gu-check');
    if (cb) { gu.items[cb.dataset.i].checked = cb.checked; renderGroupList(); }
});
document.getElementById('guList').addEventListener('input', (e) => {
    const inp = e.target.closest('.gu-custom');
    if (inp) { gu.items[inp.dataset.i].custom = inp.value.trim(); updateGroupCounter(); }
});

// =====================================================================
// 3) XEM LẠI GIỜ SỬ DỤNG theo ngày / tuần / tháng / khoảng tùy ý
// =====================================================================
let urLast = null;
let urChartInstance = null;
let urGroupBy = 'day';
let urInitialized = false;

function urPresetRange(preset) {
    const t = vnTodayStr();
    const y = t.slice(0, 4), m = t.slice(5, 7);
    const lastDayOf = (ym) => { const [yy, mm] = ym.split('-').map(Number); return `${ym}-${String(new Date(Date.UTC(yy, mm, 0)).getUTCDate()).padStart(2, '0')}`; };
    switch (preset) {
        case 'today': return [t, t];
        case 'yesterday': return [addDaysStr(t, -1), addDaysStr(t, -1)];
        case '7': return [addDaysStr(t, -6), t];
        case '30': return [addDaysStr(t, -29), t];
        case 'thisMonth': return [`${y}-${m}-01`, t];
        case 'lastMonth': { const p = addDaysStr(`${y}-${m}-01`, -1).slice(0, 7); return [`${p}-01`, lastDayOf(p)]; }
        case 'thisYear': return [`${y}-01-01`, t];
        default: return null;
    }
}

async function renderUsageReportView() {
    if (!urInitialized) {
        urInitialized = true;
        const deptSel = document.getElementById('urDept');
        if (userProfile.role === 'user') {
            document.getElementById('urDeptWrap').style.display = 'none';
        } else {
            fillDeptSelect(deptSel, { includeAll: true, value: dom.departmentSelect.value || 'all' });
        }
        document.getElementById('urCategory').innerHTML = '<option value="all">Tất cả nhóm</option>' +
            equipmentCategories.map(c => `<option value="${escapeHtml(c.key)}">${escapeHtml(c.label)}</option>`).join('');
        const [f, t] = urPresetRange('30');
        document.getElementById('urFrom').value = f; document.getElementById('urTo').value = t;
        document.getElementById('urTo').max = vnTodayStr(); document.getElementById('urFrom').max = vnTodayStr();
        await loadUrEquipmentOptions();
    }
    runUsageReport();
}

// Ô "Thiết bị": danh sách thiết bị của khoa (lọc theo nhóm đang chọn)
let urDeptItems = [];
async function loadUrEquipmentOptions() {
    const sel = document.getElementById('urEquipment');
    const dept = userProfile.role === 'user' ? userProfile.departmentKey : document.getElementById('urDept').value;
    if (dept === 'all') {
        urDeptItems = [];
        sel.innerHTML = '<option value="all">Tất cả thiết bị (chọn 1 khoa để lọc từng máy)</option>';
        sel.disabled = true;
        return;
    }
    sel.disabled = false;
    try {
        const res = await fetchWithAuth(`${API_BASE_URL}/api/usage/day?dept=${encodeURIComponent(dept)}`);
        const data = await res.json().catch(() => ({}));
        urDeptItems = res.ok ? data.items : [];
    } catch (e) { urDeptItems = []; }
    fillUrEquipmentSelect();
}
function fillUrEquipmentSelect() {
    const sel = document.getElementById('urEquipment');
    if (sel.disabled) return;
    const cat = document.getElementById('urCategory').value;
    const cur = sel.value;
    const items = urDeptItems.filter(it => cat === 'all' || it.categoryKey === cat);
    sel.innerHTML = `<option value="all">Tất cả thiết bị (${items.length})</option>` +
        items.map(it => `<option value="${escapeHtml(it._id)}">${escapeHtml(it.name)} — ${escapeHtml(it.serial)}</option>`).join('');
    if ([...sel.options].some(o => o.value === cur)) sel.value = cur;
}

// Xem toàn viện theo từng ngày chỉ hỗ trợ tối đa 62 ngày -> tự chuyển sang gom theo tuần/tháng
function urAutoGroupBy() {
    const from = document.getElementById('urFrom').value, to = document.getElementById('urTo').value;
    const isAll = userProfile.role !== 'user' && document.getElementById('urDept').value === 'all';
    if (!isAll || urGroupBy !== 'day' || !from || !to) return;
    const days = (new Date(to) - new Date(from)) / 86400000 + 1;
    if (days > 62) {
        setUrGroupBy(days <= 62 * 7 ? 'week' : 'month');
        showToast(`Xem toàn viện nhiều ngày: đã chuyển sang gom theo ${urGroupBy === 'week' ? 'tuần' : 'tháng'}.`, 'info');
    }
}

async function runUsageReport() {
    urAutoGroupBy();
    const from = document.getElementById('urFrom').value, to = document.getElementById('urTo').value;
    if (!from || !to) { Swal.fire('Chưa chọn thời gian', 'Vui lòng chọn "Từ ngày" và "Đến ngày".', 'warning'); return; }
    if (from > to) { Swal.fire('Khoảng thời gian chưa đúng', '"Từ ngày" phải trước hoặc bằng "Đến ngày".', 'warning'); return; }
    const params = new URLSearchParams({
        from, to, groupBy: urGroupBy,
        category: document.getElementById('urCategory').value,
        equipmentId: document.getElementById('urEquipment').value || 'all'
    });
    if (userProfile.role !== 'user') params.set('dept', document.getElementById('urDept').value);
    const runBtn = document.getElementById('urRunBtn');
    runBtn.disabled = true;
    try {
        const res = await fetchWithAuth(`${API_BASE_URL}/api/usage/report?${params}`);
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.message || 'Không lập được báo cáo.');
        urLast = data;
        renderUsageReport();
    } catch (error) {
        handleApiError(error, 'Xem giờ sử dụng');
    } finally { runBtn.disabled = false; }
}

const UNIT_TEXT = { day: 'ngày', week: 'tuần', month: 'tháng' };

function renderUsageReport() {
    const d = urLast, s = d.summary;
    const showDept = d.dept === 'all';
    document.getElementById('urKpis').innerHTML = `
        <div class="stat-card total"><h3>Tổng giờ sử dụng</h3><div class="value">${fmtNum(s.totalHours)}<small> giờ</small></div><p class="kpi-sub">${fmtVNDate(d.from)} – ${fmtVNDate(d.to)}${s.estimatedHours ? `<br><span class="est-tag">trong đó ${fmtNum(s.estimatedHours)} giờ ước tính</span>` : ''}</p></div>
        <div class="stat-card active"><h3>Số thiết bị</h3><div class="value">${fmtNum(s.devices)}</div><p class="kpi-sub">trong phạm vi lọc</p></div>
        <div class="stat-card maintenance"><h3>TB giờ / máy / ngày</h3><div class="value">${fmtNum(s.avgPerLoggedDay)}<small> giờ</small></div><p class="kpi-sub">≈ ${fmtNum(s.avgPerLoggedDay / d.ratedHoursPerDay * 100)}% công suất ${d.ratedHoursPerDay}h</p></div>
        <div class="stat-card ${s.coveragePercent < 70 ? 'inactive' : 'active'}"><h3>Độ đầy đủ dữ liệu</h3><div class="value">${s.coveragePercent}%</div><p class="kpi-sub">${fmtNum(s.loggedDeviceDays)}/${fmtNum(s.expectedDeviceDays)} máy-ngày đã ghi</p></div>`;

    // Biểu đồ tổng giờ theo kỳ
    document.getElementById('urChartTitle').textContent = `Tổng giờ sử dụng theo ${UNIT_TEXT[d.groupBy]} (${s.devices} thiết bị)`;
    const ctx = document.getElementById('urChart').getContext('2d');
    if (urChartInstance) urChartInstance.destroy();
    urChartInstance = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: d.periods.map(p => p.label),
            datasets: [{ label: 'Tổng giờ', data: d.periods.map(p => p.hours), backgroundColor: '#3b82f6', hoverBackgroundColor: '#1d4ed8', borderRadius: 4, maxBarThickness: 36 }]
        },
        options: {
            responsive: true, maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
                tooltip: {
                    backgroundColor: '#1e293b', padding: 10, cornerRadius: 8,
                    callbacks: {
                        title: (items) => { const p = d.periods[items[0].dataIndex]; return p.start === p.end ? fmtVNDate(p.start) : `${fmtVNDate(p.start)} – ${fmtVNDate(p.end)}`; },
                        label: (item) => { const p = d.periods[item.dataIndex]; return [`Tổng: ${fmtNum(p.hours)} giờ`, `${p.devicesLogged}/${s.devices} máy có ghi`]; }
                    }
                }
            },
            scales: {
                x: { grid: { display: false }, ticks: { color: '#5b6472', maxRotation: 0, autoSkip: true, autoSkipPadding: 8 } },
                y: { beginAtZero: true, grid: { color: '#eef1f6' }, border: { display: false }, ticks: { color: '#5b6472' }, title: { display: true, text: 'giờ', color: '#5b6472' } }
            }
        }
    });

    // Bảng theo nhóm
    const catCard = document.getElementById('urCatCard');
    catCard.style.display = d.categories.length > 1 ? '' : 'none';
    document.getElementById('urCatTable').innerHTML = `<thead><tr><th>Nhóm thiết bị</th><th class="num">Số máy</th><th class="num">Tổng giờ</th><th class="num">TB giờ/máy/ngày</th><th class="num">Độ đầy đủ</th></tr></thead><tbody>${
        d.categories.map(c => `<tr><td>${categoryTag(c.key) || escapeHtml(c.label)}</td><td class="num">${c.devices}</td><td class="num"><b>${fmtNum(c.total)}</b></td><td class="num">${fmtNum(c.avgPerLoggedDay)}</td><td class="num">${coverageCell(c.coveragePercent)}</td></tr>`).join('')
    }</tbody>`;

    // Bảng theo thiết bị
    document.getElementById('urDevTable').innerHTML = `<thead><tr><th>Thiết bị</th>${showDept ? '<th>Khoa</th>' : ''}<th class="num">Tổng giờ</th><th class="num">Ngày có ghi</th><th class="num">Ngày thiếu</th><th class="num">TB giờ/ngày</th><th class="num">Hiệu suất</th></tr></thead><tbody>${
        d.devices.map(v => `<tr><td><div class="gu-name">${escapeHtml(v.name)}</div><div class="gu-sub">${escapeHtml(v.serial)} ${categoryTag(v.categoryKey)}${v.status === 'inactive' ? ' <span class="status inactive">Ngừng HĐ</span>' : ''}</div></td>${
            showDept ? `<td>${escapeHtml(v.departmentName)}</td>` : ''}<td class="num"><b>${fmtNum(v.total)}</b>${v.estimatedTotal ? `<div class="gu-sub est-text" title="Số giờ ước tính trong tổng">ước tính ${fmtNum(v.estimatedTotal)}</div>` : ''}</td><td class="num">${v.loggedDays}/${v.expectedDays}</td><td class="num">${v.missingDays ? `<span class="bad">${v.missingDays}</span>` : '0'}</td><td class="num">${fmtNum(v.avgPerLoggedDay)}</td><td class="num">${effCell(v.efficiencyPercent)}</td></tr>`).join('')
        || `<tr><td colspan="${showDept ? 7 : 6}" style="text-align:center">Không có thiết bị nào phù hợp.</td></tr>`
    }</tbody>`;

    renderUsageMatrix();
}

function coverageCell(p) { return `<span class="${p < 70 ? 'bad' : ''}">${p}%</span>`; }
function effCell(p) {
    const cls = p >= 80 ? 'eff-over' : (p >= 50 ? 'eff-high' : 'eff-normal');
    const label = p >= 80 ? 'quá tải' : (p >= 50 ? 'cao' : '');
    return `<span class="eff-pill ${cls}">${fmtNum(p)}%${label ? ` · ${label}` : ''}</span>`;
}

function renderUsageMatrix() {
    const d = urLast;
    const table = document.getElementById('urMatrix');
    const hint = document.getElementById('urMatrixHint');
    document.getElementById('urMatrixUnit').textContent = UNIT_TEXT[d.groupBy];
    if (d.periods.length > 62) {
        table.innerHTML = '';
        hint.textContent = `Khoảng thời gian có ${d.periods.length} ${UNIT_TEXT[d.groupBy]}, quá nhiều để hiển thị bảng chi tiết. Hãy chọn "Gom theo tuần" hoặc "tháng" (vẫn xuất Excel đầy đủ).`;
        return;
    }
    if (d.devices.length > 400) {
        table.innerHTML = '';
        hint.textContent = 'Quá nhiều thiết bị để hiển thị bảng chi tiết. Hãy lọc theo khoa hoặc nhóm (vẫn xuất Excel đầy đủ).';
        return;
    }
    const perDayMax = d.groupBy === 'day' ? 24 : null;
    hint.textContent = d.groupBy === 'day'
        ? 'Mỗi ô là số giờ máy chạy trong ngày (màu đậm = chạy nhiều). Ô trống = chưa ghi.'
        : `Mỗi ô là tổng số giờ máy chạy trong ${UNIT_TEXT[d.groupBy]}. Ô trống = chưa ghi ngày nào.`;
    const maxVal = perDayMax || Math.max(1, ...d.devices.flatMap(v => Object.values(v.series)));
    const head = `<thead><tr><th class="sticky">Thiết bị</th>${d.periods.map(p => `<th title="${p.start === p.end ? fmtVNDate(p.start) : fmtVNDate(p.start) + ' – ' + fmtVNDate(p.end)}">${escapeHtml(p.label)}</th>`).join('')}<th>Tổng</th></tr></thead>`;
    const rows = d.devices.map(v => `<tr><th class="sticky"><span class="gu-name">${escapeHtml(v.name)}</span><span class="gu-sub">${escapeHtml(v.serial)}</span></th>${
        d.periods.map(p => {
            const h = v.series[p.key];
            return h === undefined ? '<td class="zero"></td>' : `<td class="hcell" style="--a:${(0.08 + 0.6 * Math.min(h, maxVal) / maxVal).toFixed(2)}">${fmtNum(h)}</td>`;
        }).join('')}<td class="tot">${fmtNum(v.total)}</td></tr>`).join('');
    const foot = `<tfoot><tr><th class="sticky">Tổng cộng</th>${d.periods.map(p => `<td class="tot">${p.hours ? fmtNum(p.hours) : ''}</td>`).join('')}<td class="tot">${fmtNum(d.summary.totalHours)}</td></tr></tfoot>`;
    table.innerHTML = head + '<tbody>' + rows + '</tbody>' + foot;
}

document.getElementById('urPreset').addEventListener('change', (e) => {
    const r = urPresetRange(e.target.value);
    if (r) { document.getElementById('urFrom').value = r[0]; document.getElementById('urTo').value = r[1]; runUsageReport(); }
});
['urFrom', 'urTo'].forEach(id => document.getElementById(id).addEventListener('change', () => { document.getElementById('urPreset').value = 'custom'; }));
document.getElementById('urDept').addEventListener('change', async () => {
    document.getElementById('urEquipment').value = 'all';
    await loadUrEquipmentOptions();
    runUsageReport();
});
document.getElementById('urCategory').addEventListener('change', () => { fillUrEquipmentSelect(); runUsageReport(); });
document.getElementById('urEquipment').addEventListener('change', runUsageReport);
document.getElementById('urRunBtn').addEventListener('click', runUsageReport);
function setUrGroupBy(g) {
    urGroupBy = g;
    document.querySelectorAll('.ur-group-by .ur-seg button').forEach(b => b.classList.toggle('active', b.dataset.g === g));
}
document.querySelector('.ur-group-by .ur-seg').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-g]');
    if (!b) return;
    setUrGroupBy(b.dataset.g);
    runUsageReport();
});

document.getElementById('urExportBtn').addEventListener('click', () => {
    const d = urLast;
    if (!d) { Swal.fire('Chưa có dữ liệu', 'Hãy bấm "Xem" để lập báo cáo trước khi xuất Excel.', 'info'); return; }
    const wb = XLSX.utils.book_new();
    const autoWidth = (rows) => Object.keys(rows[0] || {}).map(h => ({ wch: Math.min(50, Math.max(h.length, ...rows.map(r => String(r[h] ?? '').length)) + 2) }));
    const addSheet = (rows, name) => { if (!rows.length) return; const ws = XLSX.utils.json_to_sheet(rows); ws['!cols'] = autoWidth(rows); XLSX.utils.book_append_sheet(wb, ws, name); };
    const scopeName = d.dept === 'all' ? 'Toàn viện' : (departments[d.dept] || d.dept);
    addSheet([
        { 'Mục': 'Phạm vi', 'Giá trị': scopeName },
        { 'Mục': 'Thời gian', 'Giá trị': `${fmtVNDate(d.from)} – ${fmtVNDate(d.to)}` },
        { 'Mục': 'Số thiết bị', 'Giá trị': d.summary.devices },
        { 'Mục': 'Tổng giờ sử dụng', 'Giá trị': d.summary.totalHours },
        { 'Mục': 'TB giờ / máy / ngày (ngày có ghi)', 'Giá trị': d.summary.avgPerLoggedDay },
        { 'Mục': 'Độ đầy đủ dữ liệu (%)', 'Giá trị': d.summary.coveragePercent }
    ], 'Tổng hợp');
    addSheet(d.categories.map(c => ({ 'Nhóm thiết bị': c.label, 'Số máy': c.devices, 'Tổng giờ': c.total, 'TB giờ/máy/ngày': c.avgPerLoggedDay, 'Độ đầy đủ (%)': c.coveragePercent })), 'Theo nhóm');
    addSheet(d.devices.map(v => ({
        'Thiết bị': v.name, 'Serial': v.serial, 'Nhóm': categoryLabel(v.categoryKey), 'Khoa': v.departmentName,
        'Tổng giờ': v.total, 'Ngày có ghi': v.loggedDays, 'Ngày cần ghi': v.expectedDays, 'Ngày thiếu': v.missingDays,
        'TB giờ/ngày': v.avgPerLoggedDay, 'Hiệu suất (%)': v.efficiencyPercent
    })), 'Theo thiết bị');
    addSheet(d.devices.map(v => {
        const row = { 'Thiết bị': v.name, 'Serial': v.serial };
        d.periods.forEach(p => { row[p.label] = v.series[p.key] ?? ''; });
        row['Tổng'] = v.total;
        return row;
    }), `Chi tiết theo ${UNIT_TEXT[d.groupBy]}`);
    const name = normalizeVN(scopeName).replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    XLSX.writeFile(wb, `Gio-su-dung_${name}_${d.from}_${d.to}.xlsx`);
});

// =====================================================================
// HIỆU ỨNG CHUYỂN TRANG MƯỢT (lấy cảm hứng từ koenigsegg.com)
//  1. Màn che xanh đậm quét chéo từ trên xuống, nội dung cũ trôi xuống và mờ dần
//  2. Khi đã che kín: đổi trang + tải dữ liệu (nếu máy chủ chậm thì hiện logo + vòng xoay)
//  3. Màn che quét tiếp xuống để lộ trang mới, các khối nội dung trồi lên lần lượt
//  - Thanh tiến trình mảnh ở mép trên khi đang gọi máy chủ
//  - Ô sáng ở menu bên trái trượt theo mục đang chọn
//  - Người dùng bật "giảm chuyển động" trong hệ điều hành thì chỉ mờ nhẹ, không quét
// =====================================================================
const PT = {
    el: document.getElementById('pageTransition'),
    fill: document.querySelector('#pageTransition .pt-fill'),
    fade: document.querySelector('#pageTransition .pt-fade'),
    brand: document.querySelector('#pageTransition .pt-brand'),
    content: document.querySelector('.main-content'),
    covered: true,          // trang khởi động đang được che (xem index.html)
    busy: false,
    pending: null,
    current: null,
    reduce: window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches
};
const EASE_WIPE = 'cubic-bezier(0.76, 0, 0.24, 1)';
const EASE_OUT = 'cubic-bezier(0.2, 0, 0, 1)';
const COVER_MS = 460, REVEAL_MS = 640, MAX_WAIT_MS = 1600;
const ptWait = (ms) => new Promise(r => setTimeout(r, ms));
// Cạnh chéo: phía trái đi trước phía phải 25% chiều cao
const CLIP_COVER_FROM = 'polygon(0% 0%, 100% 0%, 100% -25%, 0% 0%)';
const CLIP_FULL = 'polygon(0% 0%, 100% 0%, 100% 100%, 0% 125%)';
const CLIP_REVEAL_FROM = 'polygon(0% 0%, 100% -25%, 100% 100%, 0% 100%)';
const CLIP_REVEAL_TO = 'polygon(0% 125%, 100% 100%, 100% 100%, 0% 100%)';

function ptFinished(anim) { return anim && anim.finished ? anim.finished.catch(() => {}) : Promise.resolve(); }

async function ptCover() {
    if (PT.covered) return;
    PT.covered = true;
    PT.el.classList.add('is-active');
    if (PT.reduce || !PT.fill.animate) {
        PT.fill.style.clipPath = CLIP_FULL;
        PT.fill.style.opacity = '0';
        await ptFinished(PT.fill.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 160, fill: 'forwards' }));
        PT.fill.style.opacity = '1';
        return;
    }
    PT.fill.style.opacity = '1';
    const a = PT.fill.animate([{ clipPath: CLIP_COVER_FROM }, { clipPath: CLIP_FULL }], { duration: COVER_MS, easing: EASE_WIPE, fill: 'forwards' });
    PT.fade.animate([{ opacity: 0 }, { opacity: 0.55 }], { duration: COVER_MS, easing: 'ease-in', fill: 'forwards' });
    if (PT.content) PT.content.animate([{ transform: 'translateY(0)', opacity: 1 }, { transform: 'translateY(70px)', opacity: 0.7 }], { duration: COVER_MS, easing: EASE_WIPE });
    await ptFinished(a);
    PT.fill.style.clipPath = CLIP_FULL;
}

async function ptReveal() {
    if (!PT.covered) return;
    PT.brand.classList.remove('show');
    clearTimeout(PT.brandTimer);
    window.scrollTo(0, 0);
    ptStagger();
    if (PT.reduce || !PT.fill.animate) {
        await ptFinished(PT.fill.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 200, fill: 'forwards' }));
    } else {
        PT.fade.getAnimations().forEach(x => x.cancel());
        const a = PT.fill.animate([{ clipPath: CLIP_REVEAL_FROM }, { clipPath: CLIP_REVEAL_TO }], { duration: REVEAL_MS, easing: EASE_WIPE, fill: 'forwards' });
        if (PT.content) PT.content.animate([{ transform: 'translateY(90px)' }, { transform: 'translateY(0)' }], { duration: REVEAL_MS + 300, easing: EASE_OUT });
        await ptFinished(a);
    }
    PT.fill.getAnimations().forEach(x => x.cancel());
    PT.fill.style.clipPath = CLIP_REVEAL_TO;
    PT.el.classList.remove('is-active', 'is-boot');
    PT.covered = false;
}

// Các khối nội dung của trang mới trồi lên lần lượt (tiêu đề, thẻ số liệu, bảng...)
function ptStagger() {
    if (PT.reduce) return;
    const view = [...document.querySelectorAll('.view-container')].find(v => v.style.display === 'block')
        || (dom.loginContainer.style.display !== 'none' ? dom.loginContainer : null);
    if (!view) return;
    let blocks = [...view.children].filter(el => el.offsetParent !== null || el === view);
    // Khối thẻ số liệu: cho từng thẻ trồi lên riêng
    blocks = blocks.flatMap(el => (el.classList.contains('stats-cards') || el.classList.contains('st-grid')) ? [...el.children].slice(0, 12) : [el]);
    blocks.slice(0, 16).forEach((el, i) => {
        el.animate([{ opacity: 0, transform: 'translateY(26px)' }, { opacity: 1, transform: 'translateY(0)' }],
            { duration: 750, delay: 140 + i * 55, easing: EASE_OUT, fill: 'backwards' });
    });
}

// Đổi trang có hiệu ứng. Các nơi gọi switchView(...) cũ đều tự động dùng hàm này.
async function switchView(viewName, param = null) {
    if (PT.busy) { PT.pending = [viewName, param]; return; }
    // Bấm lại đúng trang đang xem: chỉ tải lại dữ liệu, không quét màn che
    if (!PT.covered && viewName === PT.current && viewName !== 'profile') {
        switchViewNow(viewName, param);
        return;
    }
    PT.busy = true;
    try {
        await ptCover();
        // Máy chủ chậm (vd Render ngủ) -> hiện logo + vòng xoay trên màn che
        PT.brandTimer = setTimeout(() => PT.brand.classList.add('show'), 380);
        const loading = switchViewNow(viewName, param);
        PT.current = viewName;
        updateNavIndicator();
        await Promise.race([Promise.resolve(loading).catch(() => {}), ptWait(MAX_WAIT_MS)]);
        await ptReveal();
    } finally {
        PT.busy = false;
        if (PT.pending) { const [v, p] = PT.pending; PT.pending = null; switchView(v, p); }
    }
}

// --- Ô sáng trượt theo mục menu đang chọn ---
function updateNavIndicator() {
    const ul = document.getElementById('sidebar-main');
    if (!ul) return;
    let ind = ul.querySelector('.nav-indicator');
    if (!ind) {
        ind = document.createElement('span');
        ind.className = 'nav-indicator';
        ind.setAttribute('aria-hidden', 'true');
        ul.prepend(ind);
        ul.classList.add('has-indicator');
    }
    const active = ul.querySelector('a.active');
    if (!active || active.offsetParent === null) { ind.style.opacity = '0'; return; }
    ind.style.opacity = '1';
    const li = active.closest('li');
    ind.style.height = active.offsetHeight + 'px';
    ind.style.transform = `translateY(${(li ? li.offsetTop : 0) + active.offsetTop}px)`;
}
window.addEventListener('resize', () => updateNavIndicator());
// Menu admin được thêm sau khi đăng nhập -> cập nhật lại vị trí
new MutationObserver(() => updateNavIndicator()).observe(document.getElementById('sidebar-main'), { childList: true });

// --- Thanh tiến trình mảnh khi đang gọi máy chủ ---
const topProgress = { el: document.getElementById('topProgress'), active: 0, timer: null };
function progressStart() {
    topProgress.active++;
    if (topProgress.active > 1) return;
    clearTimeout(topProgress.timer);
    // Chỉ hiện nếu yêu cầu kéo dài hơn 150ms (tránh nhấp nháy)
    topProgress.timer = setTimeout(() => { topProgress.el.className = 'is-loading'; }, 150);
}
function progressDone() {
    topProgress.active = Math.max(0, topProgress.active - 1);
    if (topProgress.active > 0) return;
    clearTimeout(topProgress.timer);
    if (topProgress.el.className === 'is-loading') {
        topProgress.el.className = 'is-done';
        topProgress.timer = setTimeout(() => { topProgress.el.className = ''; }, 450);
    }
}

// =====================================================================
// BÁO CÁO EXCEL NỘP LÃNH ĐẠO (mặc định: máy thở) — dùng xlsx-writer.js + usage-report-xlsx.js
// =====================================================================
function rpPresetRange(preset) {
    const t = vnTodayStr();
    const y = Number(t.slice(0, 4)), m = Number(t.slice(5, 7));
    const pad2 = (n) => String(n).padStart(2, '0');
    const lastDay = (yy, mm) => `${yy}-${pad2(mm)}-${pad2(new Date(Date.UTC(yy, mm, 0)).getUTCDate())}`;
    const clamp = (d) => (d > t ? t : d);
    const q = Math.floor((m - 1) / 3);
    switch (preset) {
        case 'thisMonth': return [`${y}-${pad2(m)}-01`, t];
        case 'lastMonth': { const yy = m === 1 ? y - 1 : y, mm = m === 1 ? 12 : m - 1; return [`${yy}-${pad2(mm)}-01`, lastDay(yy, mm)]; }
        case 'thisQuarter': return [`${y}-${pad2(q * 3 + 1)}-01`, t];
        case 'lastQuarter': { const yy = q === 0 ? y - 1 : y, qq = q === 0 ? 3 : q - 1; return [`${yy}-${pad2(qq * 3 + 1)}-01`, lastDay(yy, qq * 3 + 3)]; }
        case 'half1': return [`${y}-01-01`, clamp(`${y}-06-30`)];
        case 'thisYear': return [`${y}-01-01`, t];
        default: return null;
    }
}

function openReportModal() {
    const cat = document.getElementById('rpCategory');
    if (!cat.options.length) {
        cat.innerHTML = equipmentCategories.filter(c => c.key !== 'khac').map(c => `<option value="${escapeHtml(c.key)}">${escapeHtml(c.label)}</option>`).join('');
        cat.value = 'may_tho';
    }
    const deptSel = document.getElementById('rpDept');
    if (userProfile.role === 'user') document.getElementById('rpDeptWrap').style.display = 'none';
    else if (!deptSel.options.length) fillDeptSelect(deptSel, { includeAll: true, value: 'all' });
    const [f, t] = rpPresetRange(document.getElementById('rpPreset').value) || rpPresetRange('thisYear');
    document.getElementById('rpFrom').value = f; document.getElementById('rpTo').value = t;
    ['rpFrom', 'rpTo'].forEach(id => { document.getElementById(id).max = vnTodayStr(); });
    document.getElementById('reportModal').style.display = 'flex';
}
function closeReportModal() { document.getElementById('reportModal').style.display = 'none'; }

async function exportLeadershipReport() {
    const from = document.getElementById('rpFrom').value, to = document.getElementById('rpTo').value;
    if (!from || !to || from > to) { Swal.fire('Kỳ báo cáo chưa đúng', 'Vui lòng chọn "Từ ngày" trước hoặc bằng "Đến ngày".', 'warning'); return; }
    if (typeof JSZip === 'undefined' || typeof MiniXlsx === 'undefined' || typeof UsageReportXlsx === 'undefined') {
        Swal.fire('Thiếu thư viện', 'Không tải được thư viện tạo file Excel. Vui lòng tải lại trang (Ctrl+F5) rồi thử lại.', 'error'); return;
    }
    const params = new URLSearchParams({ from, to, category: document.getElementById('rpCategory').value });
    if (userProfile.role !== 'user') params.set('dept', document.getElementById('rpDept').value);
    const btn = document.getElementById('rpExportBtn');
    btn.disabled = true;
    const oldHtml = btn.innerHTML;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Đang lập báo cáo...';
    try {
        const res = await fetchWithAuth(`${API_BASE_URL}/api/usage/category-report?${params}`);
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.message || 'Không lấy được dữ liệu báo cáo.');
        if (!data.devices || !data.devices.length) {
            Swal.fire('Không có thiết bị', `Không có ${data.category ? data.category.label.toLowerCase() : 'thiết bị'} nào trong phạm vi đã chọn.`, 'info'); return;
        }
        const wb = UsageReportXlsx.build(data, MiniXlsx);
        const blob = await wb.generate(JSZip, 'blob');
        const slug = (s) => normalizeVN(s).replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
        const name = `Bao-cao-su-dung-${slug(data.category.label)}_${slug(data.scopeName)}_${data.from}_${data.to}.xlsx`;
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob); a.download = name;
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(a.href), 4000);
        showToast(`Đã xuất báo cáo ${data.devices.length} thiết bị.`);
        closeReportModal();
    } catch (error) {
        handleApiError(error, 'Xuất báo cáo Excel');
    } finally {
        btn.disabled = false; btn.innerHTML = oldHtml;
    }
}

document.getElementById('urReportBtn').addEventListener('click', openReportModal);
document.getElementById('rpPreset').addEventListener('change', (e) => {
    const r = rpPresetRange(e.target.value);
    if (r) { document.getElementById('rpFrom').value = r[0]; document.getElementById('rpTo').value = r[1]; }
});
['rpFrom', 'rpTo'].forEach(id => document.getElementById(id).addEventListener('change', () => { document.getElementById('rpPreset').value = 'custom'; }));
document.getElementById('rpExportBtn').addEventListener('click', exportLeadershipReport);
document.getElementById('rpCancelBtn').addEventListener('click', closeReportModal);
document.getElementById('closeReportModalBtn').addEventListener('click', closeReportModal);
document.getElementById('reportModal').addEventListener('click', (e) => { if (e.target.id === 'reportModal') closeReportModal(); });

        checkAuth();
    });

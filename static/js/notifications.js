// static/js/notifications.js
// Live in-app notifications, polling, and toasts for MediFind.

(function () {
  // Do not run on login page
  if (window.location.pathname === "/login" || window.location.pathname.endsWith("/login")) {
    return;
  }

  let lastUnreadCount = null;
  let isFirstCheck = true;
  let pollTimer = null;
  let originalDocumentTitle = document.title.replace(/^\(\d+\+?\)\s*/, "");

  // Detect current user role (from body attribute, script tag, or navbar fallback)
  function detectUserRole() {
    if (document.body && document.body.getAttribute("data-user-role")) {
      return document.body.getAttribute("data-user-role");
    }
    const scriptEl = document.querySelector("script[data-role]");
    if (scriptEl && scriptEl.getAttribute("data-role")) {
      return scriptEl.getAttribute("data-role");
    }
    if (document.querySelector("a[href*='/admin/']")) return "admin";
    if (document.querySelector("a[href*='/pharmacy/']")) return "pharmacy";
    if (document.querySelector("a[href*='/my-reservations']")) return "patient";
    return "";
  }

  const userRole = detectUserRole();

  // If user is not signed in, do not run polling
  if (!userRole) {
    return;
  }

  // SVG check mark icon for mark as read button
  const checkSvg =
    '<svg class="mf-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' +
    '<polyline points="20 6 9 17 4 12"></polyline>' +
    '</svg>';

  // Updates tab title: (n) when count > 0, restored to original when 0
  function updateTabTitle(count) {
    const num = parseInt(count, 10) || 0;
    if (num > 0) {
      const prefix = num > 99 ? "(99+)" : "(" + num + ")";
      document.title = prefix + " " + originalDocumentTitle;
    } else {
      document.title = originalDocumentTitle;
    }
  }

  // Updates the red badge number on the bell (exact number, 99+ above 99, hides at 0)
  function updateBellBadge(count) {
    const badge = document.getElementById("nav-bell-badge");
    if (!badge) return;
    const num = parseInt(count, 10) || 0;
    if (num > 0) {
      badge.innerText = num > 99 ? "99+" : num;
      badge.style.display = "flex";
    } else {
      badge.innerText = "0";
      badge.style.display = "none";
    }
  }

  // Shows small toast popup at top-right with newest notification (auto-hides after 5s)
  function showToast(message, link) {
    let container = document.getElementById("notification-toast-container");
    if (!container) {
      container = document.createElement("div");
      container.id = "notification-toast-container";
      container.className = "notification-toast-container";
      document.body.appendChild(container);
    }

    const toast = document.createElement("div");
    toast.className = "notification-toast";

    const content = document.createElement("div");
    content.style.flex = "1";
    content.innerHTML =
      '<strong style="display:block;font-size:0.82rem;color:var(--primary);margin-bottom:2px;">New Notification</strong>' +
      '<span style="font-size:0.88rem;color:var(--text-dark);line-height:1.3;">' +
      escapeHtml(message) +
      "</span>";

    toast.appendChild(content);

    // Click opens link
    toast.addEventListener("click", function () {
      if (link && link !== "#") {
        window.location.href = link;
      }
    });

    container.appendChild(toast);

    // Auto-hide after 5 seconds
    setTimeout(function () {
      toast.classList.add("hiding");
      setTimeout(function () {
        if (toast.parentNode) {
          toast.parentNode.removeChild(toast);
        }
      }, 300);
    }, 5000);
  }

  function escapeHtml(text) {
    const div = document.createElement("div");
    div.innerText = text || "";
    return div.innerHTML;
  }

  // Render 5 newest notifications into the bell dropdown
  function renderBellDropdown(notifications) {
    const listEl = document.getElementById("bell-dropdown-list");
    if (!listEl) return;

    if (!notifications || notifications.length === 0) {
      listEl.innerHTML =
        '<div style="padding:16px;text-align:center;color:var(--text-muted);font-size:0.85rem;">No notifications</div>';
      return;
    }

    listEl.innerHTML = "";
    notifications.forEach(function (n) {
      const item = document.createElement("div");
      item.className = "bell-dropdown-item " + (n.is_read === 0 ? "unread" : "read");

      const linkWrapper = document.createElement("a");
      linkWrapper.href = n.link || "#";
      linkWrapper.style.flex = "1";
      linkWrapper.style.textDecoration = "none";
      linkWrapper.style.color = "inherit";
      linkWrapper.innerHTML =
        '<div style="font-size:0.86rem;margin-bottom:2px;">' +
        escapeHtml(n.message) +
        "</div>" +
        '<div style="font-size:0.75rem;color:var(--text-muted);">' +
        escapeHtml(n.created_at) +
        "</div>";

      item.appendChild(linkWrapper);

      // Tick button for unread notification
      if (n.is_read === 0) {
        const tickBtn = document.createElement("button");
        tickBtn.type = "button";
        tickBtn.className = "btn-mark-read";
        tickBtn.title = "Mark as read";
        tickBtn.innerHTML = checkSvg;
        tickBtn.addEventListener("click", function (e) {
          e.preventDefault();
          e.stopPropagation();
          markNotificationRead(n.id);
        });
        item.appendChild(tickBtn);
      }

      listEl.appendChild(item);
    });
  }

  // Handle data received from /api/notifications
  function handleNotificationsData(data) {
    const currentCount = data.unread_count || 0;

    // Show toast if unread count went UP (never on first page load)
    if (!isFirstCheck && lastUnreadCount !== null && currentCount > lastUnreadCount) {
      if (data.notifications && data.notifications.length > 0) {
        const newest = data.notifications[0];
        showToast(newest.message, newest.link);
      }
    }

    isFirstCheck = false;
    lastUnreadCount = currentCount;
    updateBellBadge(currentCount);
    updateTabTitle(currentCount);

    if (data.notifications) {
      renderBellDropdown(data.notifications.slice(0, 5));
    }
  }

  // Polls the server every 10s via fetch
  function pollNotifications() {
    fetch("/api/notifications")
      .then(function (res) {
        if (!res.ok) {
          if (pollTimer) clearInterval(pollTimer);
          return null;
        }
        return res.json();
      })
      .then(function (data) {
        if (!data) return;
        handleNotificationsData(data);
      })
      .catch(function () {
        if (pollTimer) clearInterval(pollTimer);
      });
  }

  // Mark single notification as read via POST fetch
  window.markNotificationRead = function (notifId) {
    fetch("/api/notifications/" + notifId + "/read", {
      method: "POST",
    })
      .then(function (res) {
        if (!res.ok) return null;
        return res.json();
      })
      .then(function (data) {
        if (data && data.success) {
          lastUnreadCount = data.unread_count;
          updateBellBadge(data.unread_count);
          updateTabTitle(data.unread_count);
          pollNotifications();
        }
      })
      .catch(function () {});
  };

  // Mark as read specifically from a table/list row
  window.markNotificationReadRow = function (e, notifId, rowId) {
    if (e) {
      e.preventDefault();
      e.stopPropagation();
    }
    const row = document.getElementById(rowId);
    if (row) {
      row.classList.remove("unread");
      row.classList.add("read");
      const badge = row.querySelector(".notif-new-badge");
      if (badge) badge.remove();
      const btn = row.querySelector(".btn-mark-read");
      if (btn) btn.remove();
    }
    window.markNotificationRead(notifId);
  };

  // Initialize on page load
  document.addEventListener("DOMContentLoaded", function () {
    const bellLink = document.getElementById("nav-bell-link");
    const bellDropdown = document.getElementById("nav-bell-dropdown");

    if (bellLink && bellDropdown) {
      bellLink.addEventListener("click", function (e) {
        e.preventDefault();
        bellDropdown.classList.toggle("show");
      });

      document.addEventListener("click", function (e) {
        if (!bellLink.contains(e.target) && !bellDropdown.contains(e.target)) {
          bellDropdown.classList.remove("show");
        }
      });
    }

    // Read initial badge count
    const badge = document.getElementById("nav-bell-badge");
    if (badge && badge.innerText) {
      const text = badge.innerText.trim();
      const parsed = text === "99+" ? 100 : parseInt(text, 10);
      if (!isNaN(parsed)) {
        lastUnreadCount = parsed;
        updateTabTitle(parsed);
      }
    }

    // Initial check
    pollNotifications();

    // Poll every 10 seconds
    pollTimer = setInterval(pollNotifications, 10000);
  });
})();

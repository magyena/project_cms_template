const toggleBtn = document.getElementById("toggleSidebar");
const sidebar = document.querySelector(".sidebar");

toggleBtn.addEventListener("click", () => {
  if (window.innerWidth <= 768) {
    sidebar.classList.toggle("open");
  } else {
    sidebar.classList.toggle("closed");
  }
});


// ================= AUTH CHECK =================

function isTokenExpired(token) {
  try {
    const payload = JSON.parse(atob(token.split('.')[1]));
    return payload.exp * 1000 < Date.now();
  } catch {
    return true;
  }
}

async function checkAuth() {
  const token = localStorage.getItem("token");

  if (!token || isTokenExpired(token)) {
    localStorage.removeItem("token");
    window.location.href = "/cms";
    return;
  }

  const res = await fetch("/api/me", {
    headers: {
      "Authorization": "Bearer " + token
    }
  });

  if (!res.ok) {
    localStorage.removeItem("token");
    window.location.href = "/cms";
  }
}

// jalankan saat halaman load
checkAuth();


// ================= AUTO LOGOUT (cek tiap 1 menit) =================

setInterval(async () => {
  const token = localStorage.getItem("token");

  if (!token) return;

  if (isTokenExpired(token)) {
    localStorage.removeItem("token");
    window.location.href = "/cms";
    return;
  }

  const res = await fetch("/api/me", {
    headers: {
      "Authorization": "Bearer " + token
    }
  });

  if (!res.ok) {
    localStorage.removeItem("token");
    window.location.href = "/cms";
  }

}, 60000);
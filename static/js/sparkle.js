/* ============================================================
   sparkle.js — efek sparkle yang mengikuti kursor (+ tilt kartu shield).
   Dimuat di base.html untuk semua halaman. Tidak dijalankan di
   perangkat sentuh atau jika pengguna mengaktifkan "kurangi animasi".
   ============================================================ */
(function () {
    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const touchOnly = window.matchMedia("(pointer: coarse)").matches;
    if (reduceMotion || touchOnly) return;

    /* ---------- Kanvas overlay ---------- */
    const canvas = document.createElement("canvas");
    canvas.setAttribute("aria-hidden", "true");
    canvas.style.cssText =
        "position:fixed;left:0;top:0;pointer-events:none;z-index:9999;";
    document.body.appendChild(canvas);
    const ctx = canvas.getContext("2d");

    let width = 0;
    let height = 0;
    let dpr = 1;

    function resize() {
        dpr = Math.min(window.devicePixelRatio || 1, 2);
        width = window.innerWidth;
        height = window.innerHeight;
        canvas.width = width * dpr;
        canvas.height = height * dpr;
        canvas.style.width = width + "px";
        canvas.style.height = height + "px";
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
    resize();
    window.addEventListener("resize", resize);

    /* ---------- State kursor ---------- */
    const COLORS = ["#56C1E9", "#267FA5", "#B9E3F2", "#ffffff"];
    const MAX_PARTICLES = 120;
    let particles = [];
    let mouseX = null;
    let mouseY = null;
    let lastX = null;
    let lastY = null;
    let headX = 0;      // bintang utama yang mengikuti kursor dengan halus
    let headY = 0;
    let headAlpha = 0;

    window.addEventListener("pointermove", (e) => {
        mouseX = e.clientX;
        mouseY = e.clientY;

        // Semakin cepat gerakan, semakin banyak percikan
        const dx = lastX === null ? 0 : mouseX - lastX;
        const dy = lastY === null ? 0 : mouseY - lastY;
        lastX = mouseX;
        lastY = mouseY;
        const speed = Math.hypot(dx, dy);
        const count = Math.min(3, 1 + Math.floor(speed / 10));

        for (let i = 0; i < count; i++) {
            if (particles.length >= MAX_PARTICLES) particles.shift();
            particles.push({
                x: mouseX + (Math.random() - 0.5) * 12,
                y: mouseY + (Math.random() - 0.5) * 12,
                size: Math.random() * 3.5 + 1.5,
                vx: (Math.random() - 0.5) * 1.2,
                vy: (Math.random() - 0.5) * 1.2 - 0.4,
                life: 1,
                color: COLORS[Math.floor(Math.random() * COLORS.length)],
            });
        }
    });

    window.addEventListener("pointerleave", () => {
        mouseX = null;
        mouseY = null;
        lastX = null;
        lastY = null;
    });

    /* ---------- Gambar bintang 4 sudut ---------- */
    function drawStar(x, y, r, alpha, color) {
        ctx.save();
        ctx.globalAlpha = alpha;
        ctx.fillStyle = color;
        ctx.beginPath();
        for (let i = 0; i < 8; i++) {
            const angle = (i * Math.PI) / 4;
            const radius = i % 2 === 0 ? r : r * 0.32;
            const px = x + Math.cos(angle) * radius;
            const py = y + Math.sin(angle) * radius;
            if (i === 0) ctx.moveTo(px, py);
            else ctx.lineTo(px, py);
        }
        ctx.closePath();
        ctx.fill();
        ctx.restore();
    }

    /* ---------- Loop animasi ---------- */
    function frame() {
        ctx.clearRect(0, 0, width, height);

        // Bintang utama: mengejar posisi kursor dengan easing
        if (mouseX !== null) {
            headX += (mouseX - headX) * 0.25;
            headY += (mouseY - headY) * 0.25;
            headAlpha = Math.min(1, headAlpha + 0.08);
        } else {
            headAlpha *= 0.9;
        }
        if (headAlpha > 0.02) {
            drawStar(headX, headY, 9, headAlpha, "#56C1E9");
            drawStar(headX, headY, 4, headAlpha, "#ffffff");
        }

        // Percikan kecil yang tertinggal di belakang kursor
        particles = particles.filter((p) => p.life > 0.02);
        for (const p of particles) {
            p.x += p.vx;
            p.y += p.vy;
            p.vy += 0.015;
            p.life *= 0.93;
            drawStar(p.x, p.y, p.size * p.life + 1, p.life, p.color);
        }

        requestAnimationFrame(frame);
    }
    frame();

    /* ---------- Tilt 3D pada kartu shield ---------- */
    const card = document.getElementById("shieldCard");
    if (card) {
        card.addEventListener("pointermove", (e) => {
            const rect = card.getBoundingClientRect();
            const x = (e.clientX - rect.left) / rect.width - 0.5;
            const y = (e.clientY - rect.top) / rect.height - 0.5;
            card.style.transform =
                `perspective(700px) rotateY(${x * 16}deg) rotateX(${-y * 16}deg)`;
        });
        card.addEventListener("pointerleave", () => {
            card.style.transform = "perspective(700px) rotateY(0deg) rotateX(0deg)";
        });
    }
})();

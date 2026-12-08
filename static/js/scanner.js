document.addEventListener("DOMContentLoaded", () => {
    // --- Navigasi Tab ---
    const tabBtns = document.querySelectorAll(".tab-btn");
    const tabPanes = document.querySelectorAll(".tab-pane");

    tabBtns.forEach(btn => {
        btn.addEventListener("click", () => {
            tabBtns.forEach(b => b.classList.remove("active"));
            tabPanes.forEach(p => p.classList.remove("active"));
            btn.classList.add("active");
            document.getElementById(btn.dataset.tab).classList.add("active");
        });
    });

    // --- Helper Escape HTML (Keamanan XSS untuk teks dari luar) ---
    function esc(str) {
        if (str === null || str === undefined) return "";
        return String(str)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;");
    }

    function getRiskStyle(score) {
        if (score >= 60) return { alertClass: "alert-danger", color: "#dc2626" };
        if (score >= 30) return { alertClass: "alert-warning", color: "#d97706" };
        return { alertClass: "alert-success", color: "#059669" };
    }

    function renderStandardResult(container, data, emptyMsg) {
        const { alertClass, color } = getRiskStyle(data.score);
        let reasonsHtml = "";

        if (data.reasons && data.reasons.length > 0) {
            reasonsHtml = `
                <h4>Indikator yang Terdeteksi:</h4>
                <ul class="result-list">
                    ${data.reasons.map(r => `<li>${esc(r)}</li>`).join("")}
                </ul>
            `;
        } else {
            reasonsHtml = `<div class="alert alert-info">${esc(emptyMsg)}</div>`;
        }

        container.innerHTML = `
            <div class="score-box">
                <span>Skor Risiko</span>
                <span class="score-number" style="color:${color}">${data.score} / 100</span>
            </div>
            <div class="progress-track">
                <div class="progress-fill" style="width:${data.score}%; background:${color};"></div>
            </div>
            <div class="alert ${alertClass}">
                <strong>Status Risiko:</strong> ${esc(data.level)}
            </div>
            ${reasonsHtml}
        `;
        container.classList.remove("hidden");
    }

    function renderUrlItemHtml(item, isLive) {
        const { alertClass, color } = getRiskStyle(item.score);
        const expl = item.explanation || {};
        const toneMap = { error: "alert-danger", warning: "alert-warning", success: "alert-success" };
        const explClass = toneMap[expl.tone] || alertClass;

        let pointsHtml = "";
        if (expl.points && expl.points.length > 0) {
            pointsHtml = `
                <h4>Kenapa hasilnya begini?</h4>
                <ul class="result-list">
                    ${expl.points.map(p => `<li>${esc(p.icon)} ${esc(p.text)}</li>`).join("")}
                </ul>
            `;
        }

        let adviceHtml = "";
        if (expl.advice && expl.advice.length > 0) {
            adviceHtml = `
                <h4>Sebaiknya Anda:</h4>
                <ul class="result-list">
                    ${expl.advice.map(a => `<li>${esc(a)}</li>`).join("")}
                </ul>
            `;
        }

        let liveHtml = "";
        if (isLive && item.live) {
            const live = item.live;
            if (!live.reachable) {
                liveHtml = `<p style="margin-top:0.5rem;"><em>${esc(live.error || "Halaman tidak dapat dibuka.")}</em></p>`;
            } else {
                liveHtml = `
                    <div style="margin-top:0.75rem; font-size:0.88rem;">
                        <div><strong>URL akhir:</strong> ${esc(live.final_url)}</div>
                        ${live.title ? `<div><strong>Judul halaman:</strong> ${esc(live.title)}</div>` : ""}
                        ${live.status ? `<div><strong>Status HTTP:</strong> ${esc(live.status)}</div>` : ""}
                    </div>
                `;
            }
        }

        const techReasons = (item.reasons && item.reasons.length > 0)
            ? `<ul class="result-list">${item.reasons.map(r => `<li>${esc(r)}</li>`).join("")}</ul>`
            : `<p style="font-size:0.88rem; margin-top:0.4rem;">Tidak ada indikator teknis yang terdeteksi.</p>`;

        const reportBanner = item.score >= 30 && item.report_url
            ? `<div class="alert alert-info" style="margin-top:0.75rem;">Jika terindikasi penipuan, cek panduan pelaporan di <a href="${esc(item.report_url)}" target="_blank" rel="noopener">IC4 - Laporkan Penipuan</a>.</div>`
            : "";

        return `
            <div style="margin-bottom:0.5rem; font-size:0.9rem;"><strong>Target:</strong> <code>${esc(item.target)}</code></div>
            <div class="score-box">
                <span>Skor Risiko URL (${esc(item.level)})</span>
                <span class="score-number" style="color:${color}">${item.score} / 100</span>
            </div>
            <div class="progress-track">
                <div class="progress-fill" style="width:${item.score}%; background:${color};"></div>
            </div>
            ${expl.headline ? `<div class="alert ${explClass}"><strong>${esc(expl.headline)}</strong><p style="margin-top:0.35rem;">${esc(expl.summary)}</p></div>` : ""}
            ${pointsHtml}
            ${adviceHtml}
            <details class="tech-details">
                <summary>Detail Teknis</summary>
                ${techReasons}
                ${liveHtml}
            </details>
            ${reportBanner}
        `;
    }

    // --- TAB 1: DETEKSI PESAN ---
    const msgInput = document.getElementById("msg-input");
    const btnScanMsg = document.getElementById("btn-scan-msg");
    const resMsg = document.getElementById("res-msg");

    document.getElementById("btn-ex-scam").addEventListener("click", () => {
        msgInput.value = "Halo kak, ini dari kurir paket. Tolong cek resi dan lihat foto paket melalui aplikasi berikut segera: http://bit.ly/cek-paket-anda.apk";
    });

    document.getElementById("btn-ex-safe").addEventListener("click", () => {
        msgInput.value = "Halo, jangan lupa rapat kelompok DDP1 hari ini jam 15.00 WIB di perpustakaan ya.";
    });

    btnScanMsg.addEventListener("click", async () => {
        btnScanMsg.disabled = true;
        btnScanMsg.textContent = "Menganalisis...";
        try {
            const resp = await fetch("/api/scan/message", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ text: msgInput.value })
            });
            const data = await resp.json();
            if (!resp.ok) {
                resMsg.innerHTML = `<div class="alert alert-warning">${esc(data.error)}</div>`;
                resMsg.classList.remove("hidden");
            } else {
                renderStandardResult(resMsg, data, "Tidak ditemukan pola atau kata kunci penipuan umum pada pesan ini.");
            }
        } catch (err) {
            resMsg.innerHTML = `<div class="alert alert-danger">Terjadi kesalahan koneksi ke server.</div>`;
            resMsg.classList.remove("hidden");
        } finally {
            btnScanMsg.disabled = false;
            btnScanMsg.textContent = "Analisis Pesan";
        }
    });

    // --- TAB 2: CEK URL ---
    const urlInput = document.getElementById("url-input");
    const urlLive = document.getElementById("url-live-mode");
    const btnScanUrl = document.getElementById("btn-scan-url");
    const resUrl = document.getElementById("res-url");

    btnScanUrl.addEventListener("click", async () => {
        const isLive = urlLive.checked;
        btnScanUrl.disabled = true;
        btnScanUrl.textContent = isLive ? "Membuka & menganalisis halaman..." : "Menganalisis URL...";
        try {
            const resp = await fetch("/api/scan/url", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ url: urlInput.value, live: isLive })
            });
            const data = await resp.json();
            if (!resp.ok) {
                resUrl.innerHTML = `<div class="alert alert-warning">${esc(data.error)}</div>`;
            } else {
                resUrl.innerHTML = renderUrlItemHtml(data, isLive);
            }
            resUrl.classList.remove("hidden");
        } catch (err) {
            resUrl.innerHTML = `<div class="alert alert-danger">Gagal memproses URL.</div>`;
            resUrl.classList.remove("hidden");
        } finally {
            btnScanUrl.disabled = false;
            btnScanUrl.textContent = "Cek URL Sekarang";
        }
    });

    // --- TAB 3: BATCH CHECKER ---
    const btnScanBatch = document.getElementById("btn-scan-batch");
    const resBatch = document.getElementById("res-batch");

    btnScanBatch.addEventListener("click", async () => {
        const urlsText = document.getElementById("batch-urls").value;
        const isLive = document.getElementById("batch-live-mode").checked;
        const filesInput = document.getElementById("batch-files");

        const formData = new FormData();
        formData.append("urls", urlsText);
        formData.append("live", isLive);
        for (const f of filesInput.files) {
            formData.append("files", f);
        }

        btnScanBatch.disabled = true;
        btnScanBatch.textContent = "Memproses Batch Checker...";
        try {
            const resp = await fetch("/api/scan/batch", { method: "POST", body: formData });
            const data = await resp.json();
            if (!resp.ok) {
                resBatch.innerHTML = `<div class="alert alert-warning">${esc(data.error)}</div>`;
            } else {
                let html = "";
                if (data.warnings && data.warnings.length > 0) {
                    html += data.warnings.map(w => `<div class="alert alert-warning">${esc(w)}</div>`).join("");
                }
                if (data.urls && data.urls.length > 0) {
                    html += `<h3 style="margin-bottom:0.75rem;">Hasil Cek URL (${data.urls.length})</h3>`;
                    html += data.urls.map((u, idx) => `
                        <div class="batch-item-card">
                            <div style="font-weight:700; margin-bottom:0.5rem;">URL #${idx + 1}</div>
                            ${renderUrlItemHtml(u, isLive)}
                        </div>
                    `).join("");
                }
                if (data.files && data.files.length > 0) {
                    html += `<h3 style="margin:1.25rem 0 0.75rem;">Hasil Cek File (${data.files.length})</h3>`;
                    html += data.files.map(f => {
                        const { alertClass, color } = getRiskStyle(f.score);
                        const reasons = f.reasons && f.reasons.length
                            ? `<ul class="result-list">${f.reasons.map(r => `<li>${esc(r)}</li>`).join("")}</ul>`
                            : `<p style="font-size:0.88rem;">Tidak ditemukan ciri berbahaya umum.</p>`;
                        return `
                            <div class="batch-item-card">
                                <div class="score-box">
                                    <span><strong>${esc(f.target)}</strong> (${esc(f.size_kb)} KB)</span>
                                    <span class="score-number" style="color:${color}; font-size:1.2rem;">${f.score} / 100</span>
                                </div>
                                <div class="alert ${alertClass}" style="padding:0.5rem 0.75rem;">${esc(f.level)}</div>
                                ${reasons}
                            </div>
                        `;
                    }).join("");
                }
                resBatch.innerHTML = html;
            }
            resBatch.classList.remove("hidden");
        } catch (err) {
            resBatch.innerHTML = `<div class="alert alert-danger">Gagal menjalankan Batch Checker.</div>`;
            resBatch.classList.remove("hidden");
        } finally {
            btnScanBatch.disabled = false;
            btnScanBatch.textContent = "Jalankan Batch Checker";
        }
    });

    // --- TAB 4: CEK FILE ---
    const btnScanFile = document.getElementById("btn-scan-file");
    const resFile = document.getElementById("res-file");

    btnScanFile.addEventListener("click", async () => {
        const fileInput = document.getElementById("single-file");
        const formData = new FormData();
        if (fileInput.files[0]) formData.append("file", fileInput.files[0]);

        btnScanFile.disabled = true;
        btnScanFile.textContent = "Memeriksa File...";
        try {
            const resp = await fetch("/api/scan/file", { method: "POST", body: formData });
            const data = await resp.json();
            if (!resp.ok) {
                resFile.innerHTML = `<div class="alert alert-warning">${esc(data.error)}</div>`;
                resFile.classList.remove("hidden");
            } else {
                renderStandardResult(
                    resFile,
                    data,
                    "Tidak ditemukan ciri file berbahaya umum. Tetap hati-hati kalau file dari orang tidak dikenal."
                );
                const metaHtml = `
                    <div class="meta-grid">
                        <div class="meta-item">
                            <div class="meta-label">Jenis Asli File</div>
                            <div class="meta-val">${esc((data.kind || "").toUpperCase())}</div>
                        </div>
                        <div class="meta-item">
                            <div class="meta-label">Ukuran</div>
                            <div class="meta-val">${esc(data.size_kb)} KB</div>
                        </div>
                    </div>
                    <p style="font-size:0.8rem; color:var(--text-muted); word-break:break-all; margin-bottom:1rem;">
                        <strong>SHA-256:</strong> <code>${esc(data.sha256)}</code>
                    </p>
                `;
                resFile.insertAdjacentHTML("afterbegin", metaHtml);
            }
        } catch (err) {
            resFile.innerHTML = `<div class="alert alert-danger">Gagal memeriksa file.</div>`;
            resFile.classList.remove("hidden");
        } finally {
            btnScanFile.disabled = false;
            btnScanFile.textContent = "Periksa File";
        }
    });

    // --- TAB 5: SCREENSHOT SCANNER ---
    const ssFile = document.getElementById("ss-file");
    const ssPreviewBox = document.getElementById("ss-preview-box");
    const ssPreviewImg = document.getElementById("ss-preview-img");
    const btnOcrSs = document.getElementById("btn-ocr-ss");
    const ssOcrStep = document.getElementById("ss-ocr-step");
    const ssText = document.getElementById("ss-extracted-text");
    const btnAnalyzeSs = document.getElementById("btn-analyze-ss");
    const resSs = document.getElementById("res-ss");

    ssFile.addEventListener("change", () => {
        const file = ssFile.files[0];
        if (file) {
            ssPreviewImg.src = URL.createObjectURL(file);
            ssPreviewBox.classList.remove("hidden");
        } else {
            ssPreviewBox.classList.add("hidden");
        }
    });

    btnOcrSs.addEventListener("click", async () => {
        const formData = new FormData();
        if (ssFile.files[0]) formData.append("image", ssFile.files[0]);

        btnOcrSs.disabled = true;
        btnOcrSs.textContent = "Membaca teks dari gambar...";
        try {
            const resp = await fetch("/api/scan/screenshot", { method: "POST", body: formData });
            const data = await resp.json();
            if (!resp.ok) {
                resSs.innerHTML = `<div class="alert alert-danger">${esc(data.error)}</div>`;
                resSs.classList.remove("hidden");
            } else {
                resSs.classList.add("hidden");
                ssText.value = data.text || "";
                ssOcrStep.classList.remove("hidden");
            }
        } catch (err) {
            resSs.innerHTML = `<div class="alert alert-danger">Gagal memproses screenshot.</div>`;
            resSs.classList.remove("hidden");
        } finally {
            btnOcrSs.disabled = false;
            btnOcrSs.textContent = "Baca Teks dari Screenshot";
        }
    });

    btnAnalyzeSs.addEventListener("click", async () => {
        btnAnalyzeSs.disabled = true;
        btnAnalyzeSs.textContent = "Menganalisis teks...";
        try {
            const resp = await fetch("/api/scan/message", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ text: ssText.value })
            });
            const data = await resp.json();
            if (!resp.ok) {
                resSs.innerHTML = `<div class="alert alert-warning">${esc(data.error)}</div>`;
                resSs.classList.remove("hidden");
            } else {
                renderStandardResult(resSs, data, "Tidak ditemukan pola atau kata kunci penipuan umum pada pesan ini.");
            }
        } catch (err) {
            resSs.innerHTML = `<div class="alert alert-danger">Gagal menganalisis teks.</div>`;
            resSs.classList.remove("hidden");
        } finally {
            btnAnalyzeSs.disabled = false;
            btnAnalyzeSs.textContent = "Analisis Teks Hasil Scan";
        }
    });
});
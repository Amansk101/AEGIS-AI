if(!document.body.classList.contains('aegis-print-view')){
/* AEGIS AI â€” progressive enhancement helpers (vanilla JS only). */
(function () {
    "use strict";

    const doc = document;
    const prefersReducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    /* Count only values emitted by the backend; reduced motion shows the final value immediately. */
    doc.querySelectorAll("[data-count-up]").forEach(function (element) {
        const target = Math.max(0, parseInt(element.getAttribute("data-count-up"), 10) || 0);
        const formatter = new Intl.NumberFormat("en-IN");
        function renderFinal() { element.textContent = formatter.format(target); }
        function animateCount() {
            if (element.dataset.counted === "true") return;
            element.dataset.counted = "true";
            if (prefersReducedMotion) { renderFinal(); return; }
            const started = performance.now();
            const duration = 900;
            function frame(now) {
                const progress = Math.min(1, (now - started) / duration);
                const eased = 1 - Math.pow(1 - progress, 3);
                element.textContent = formatter.format(Math.round(target * eased));
                if (progress < 1) window.requestAnimationFrame(frame);
            }
            window.requestAnimationFrame(frame);
        }
        if ("IntersectionObserver" in window && !prefersReducedMotion) {
            const counterObserver = new IntersectionObserver(function (entries) {
                if (!entries[0].isIntersecting) return;
                counterObserver.disconnect();
                animateCount();
            }, { threshold: .45 });
            counterObserver.observe(element);
        } else {
            animateCount();
        }
    });

    /* ------------------------------------------------------ floating navbar */
    const publicNav = doc.querySelector("[data-aegis-nav]");
    if (publicNav) {
        let scrollQueued = false;
        function updateNavDepth() {
            publicNav.classList.toggle("is-compact", window.scrollY > 18);
            scrollQueued = false;
        }
        window.addEventListener("scroll", function () {
            if (scrollQueued) return;
            scrollQueued = true;
            window.requestAnimationFrame(updateNavDepth);
        }, { passive: true });
        updateNavDepth();
    }

    /* The public navigation still works when the remote Bootstrap bundle is unavailable. */
    if (!window.bootstrap) {
        doc.querySelectorAll(".navbar-toggler[data-bs-target]").forEach(function (toggle) {
            toggle.addEventListener("click", function () {
                const menu = doc.querySelector(toggle.getAttribute("data-bs-target"));
                if (!menu) return;
                const open = !menu.classList.contains("show");
                menu.classList.toggle("show", open);
                toggle.setAttribute("aria-expanded", String(open));
            });
        });
    }

    /* ---------------------------------------------------- sidebar (mobile) */
    const sidebar = doc.getElementById("aegisSidebar");
    const backdrop = doc.querySelector(".aegis-sidebar-backdrop");

    function closeSidebar() {
        if (!sidebar) return;
        sidebar.classList.remove("is-open");
        if (backdrop) backdrop.hidden = true;
    }

    doc.addEventListener("click", function (event) {
        const toggle = event.target.closest("[data-sidebar-toggle]");
        if (toggle && sidebar) {
            sidebar.classList.add("is-open");
            if (backdrop) backdrop.hidden = false;
            return;
        }
        if (event.target.closest("[data-sidebar-close]") || event.target === backdrop) {
            closeSidebar();
        }
    });

    /* ------------------------------------------- sidebar scroll persistence */
    // The sidebar is re-rendered on every navigation, so without this it would
    // jump back to the top each time a link is clicked. Remember the scroll
    // offset in sessionStorage (per tab) and restore it on load.
    const sidebarNav = doc.querySelector(".aegis-sidebar-nav");
    if (sidebarNav) {
        const SCROLL_KEY = "aegis:sidebar-scroll";
        try {
            const saved = window.sessionStorage.getItem(SCROLL_KEY);
            if (saved !== null) sidebarNav.scrollTop = parseInt(saved, 10) || 0;
            sidebarNav.addEventListener("scroll", function () {
                window.sessionStorage.setItem(SCROLL_KEY, String(sidebarNav.scrollTop));
            }, { passive: true });
        } catch (e) { /* sessionStorage unavailable â€” ignore */ }
    }

    /* --------------------------------------------------------- auto-dismiss */
    doc.querySelectorAll(".aegis-flash-stack .alert").forEach(function (alert, index) {
        window.setTimeout(function () {
            if (window.bootstrap && window.bootstrap.Alert) {
                window.bootstrap.Alert.getOrCreateInstance(alert).close();
            }
        }, 7000 + index * 400);
    });

    /* ------------------------------------------------------- file previews */
    doc.querySelectorAll("[data-file-input]").forEach(function (input) {
        const previewSelector = input.getAttribute("data-file-input");
        const preview = previewSelector ? doc.querySelector(previewSelector) : null;
        const nameTarget = doc.querySelector("[data-file-name]");
        const drop = input.closest(".aegis-upload-drop");

        function render() {
            const file = input.files && input.files[0];
            if (!file) {
                if (preview) preview.innerHTML = "";
                if (nameTarget) nameTarget.textContent = "";
                return;
            }
            if (nameTarget) nameTarget.textContent = file.name + " Â· " + formatBytes(file.size);
            if (!preview) return;
            const kind = (file.type || "").split("/")[0];
            if (kind === "image") {
                const url = URL.createObjectURL(file);
                preview.innerHTML = '<img class="aegis-preview mt-3" alt="Selected image preview" src="' + url + '">';
            } else if (kind === "audio") {
                const url = URL.createObjectURL(file);
                preview.innerHTML = '<audio class="mt-3 w-100" controls preload="metadata" src="' + url + '"></audio>';
            } else {
                preview.innerHTML = "";
            }
        }

        input.addEventListener("change", render);

        if (drop) {
            ["dragenter", "dragover"].forEach(function (type) {
                drop.addEventListener(type, function (e) {
                    e.preventDefault();
                    drop.classList.add("is-dragging");
                });
            });
            ["dragleave", "drop"].forEach(function (type) {
                drop.addEventListener(type, function (e) {
                    e.preventDefault();
                    drop.classList.remove("is-dragging");
                });
            });
            drop.addEventListener("drop", function (e) {
                const files = e.dataTransfer && e.dataTransfer.files;
                if (files && files.length) {
                    input.files = files;
                    render();
                }
            });
        }
    });

    function formatBytes(bytes) {
        if (!bytes) return "0 B";
        const units = ["B", "KB", "MB", "GB"];
        const index = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
        return (bytes / Math.pow(1024, index)).toFixed(index === 0 ? 0 : 1) + " " + units[index];
    }

    /* ------------------------------------------------------ character count */
    doc.querySelectorAll("[data-counter], [data-char-counter]").forEach(function (input) {
        const sel = input.getAttribute("data-counter") || ("#" + input.getAttribute("data-char-counter"));
        const target = doc.querySelector(sel);
        if (!target) return;
        const max = input.getAttribute("maxlength");
        function update() {
            target.textContent = input.value.length + (max ? " / " + max : "") + " characters";
        }
        input.addEventListener("input", update);
        update();
    });

    /* -------------------------------------------------- paste / clear / sample */
    doc.addEventListener("click", function (event) {
        const passwordToggle = event.target.closest("[data-toggle-password]");
        if (passwordToggle) {
            const input = passwordToggle.parentElement.querySelector("[data-password-input]");
            if (input) {
                const showing = input.type === "text";
                input.type = showing ? "password" : "text";
                passwordToggle.setAttribute("aria-label", showing ? "Show password" : "Hide password");
                passwordToggle.innerHTML = showing ? '<i class="bi bi-eye"></i>' : '<i class="bi bi-eye-slash"></i>';
            }
            return;
        }

        const pasteBtn = event.target.closest("[data-paste]");
        if (pasteBtn) {
            const target = doc.querySelector(pasteBtn.getAttribute("data-paste"));
            if (target && navigator.clipboard && navigator.clipboard.readText) {
                navigator.clipboard.readText().then(function (text) {
                    target.value = text;
                    target.dispatchEvent(new Event("input", { bubbles: true }));
                    target.focus();
                }).catch(function () {});
            }
            return;
        }

        const clearBtn = event.target.closest("[data-clear]");
        if (clearBtn) {
            const target = doc.querySelector(clearBtn.getAttribute("data-clear"));
            if (target) {
                target.value = "";
                target.dispatchEvent(new Event("input", { bubbles: true }));
                target.focus();
            }
            return;
        }

        const sampleBtn = event.target.closest("[data-sample-target]");
        if (sampleBtn) {
            const target = doc.querySelector(sampleBtn.getAttribute("data-sample-target"));
            const value = sampleBtn.getAttribute("data-sample-value") || "";
            if (target) {
                target.value = value;
                target.dispatchEvent(new Event("input", { bubbles: true }));
            }
            const secondarySel = sampleBtn.getAttribute("data-sample-secondary-target");
            if (secondarySel) {
                const sec = doc.querySelector(secondarySel);
                if (sec) {
                    sec.value = sampleBtn.getAttribute("data-sample-secondary-value") || "";
                    sec.dispatchEvent(new Event("input", { bubbles: true }));
                }
            }
        }
    });

    /* --------------------------------------------- circular SVG risk gauges */
    doc.querySelectorAll("[data-ring-gauge]").forEach(function (gauge) {
        const target = Math.max(0, Math.min(100, parseInt(gauge.getAttribute("data-score-target") || "0", 10) || 0));
        const circle = gauge.querySelector(".aegis-ring-progress");
        const numEl = gauge.querySelector("[data-ring-number]");
        if (!circle) return;
        const circumference = 2 * Math.PI * 52; // r=52 -> 326.726
        circle.style.strokeDasharray = String(circumference);
        const finalOffset = circumference * (1 - target / 100);

        if (prefersReducedMotion) {
            circle.style.strokeDashoffset = String(finalOffset);
            if (numEl) numEl.textContent = String(target);
            return;
        }

        circle.style.strokeDashoffset = String(circumference);
        window.requestAnimationFrame(function () {
            window.requestAnimationFrame(function () {
                circle.style.strokeDashoffset = String(finalOffset);
            });
        });

        if (numEl && target > 0) {
            const start = performance.now();
            const duration = 700;
            function step(now) {
                const progress = Math.min(1, (now - start) / duration);
                numEl.textContent = String(Math.round(target * progress));
                if (progress < 1) window.requestAnimationFrame(step);
            }
            window.requestAnimationFrame(step);
        }
    });

    /* ------------------------------------------ hero connected particle net */
    const particleCanvas = doc.getElementById("aegisParticleNet");
    if (particleCanvas && !prefersReducedMotion) {
        const ctx = particleCanvas.getContext("2d");
        let width = 0, height = 0;
        const nodes = [];
        const COUNT = 34;

        function resize() {
            width = particleCanvas.width = particleCanvas.offsetWidth || 800;
            height = particleCanvas.height = particleCanvas.offsetHeight || 520;
        }
        resize();
        window.addEventListener("resize", resize);

        for (let i = 0; i < COUNT; i++) {
            nodes.push({
                x: Math.random() * width,
                y: Math.random() * height,
                vx: (Math.random() - 0.5) * 0.45,
                vy: (Math.random() - 0.5) * 0.45,
                r: 1.4 + Math.random() * 1.4
            });
        }

        function tick() {
            ctx.clearRect(0, 0, width, height);
            for (let i = 0; i < nodes.length; i++) {
                const a = nodes[i];
                a.x += a.vx;
                a.y += a.vy;
                if (a.x < 0 || a.x > width) a.vx *= -1;
                if (a.y < 0 || a.y > height) a.vy *= -1;

                ctx.beginPath();
                ctx.arc(a.x, a.y, a.r, 0, Math.PI * 2);
                ctx.fillStyle = i % 3 === 0 ? "rgba(255, 129, 120, 0.7)" : "rgba(255, 90, 78, 0.7)";
                ctx.fill();

                for (let j = i + 1; j < nodes.length; j++) {
                    const b = nodes[j];
                    const dx = a.x - b.x;
                    const dy = a.y - b.y;
                    const dist = Math.hypot(dx, dy);
                    if (dist < 130) {
                        ctx.beginPath();
                        ctx.moveTo(a.x, a.y);
                        ctx.lineTo(b.x, b.y);
                        ctx.strokeStyle = "rgba(255, 90, 78, " + (0.22 * (1 - dist / 130)).toFixed(3) + ")";
                        ctx.lineWidth = 1;
                        ctx.stroke();
                    }
                }
            }
            window.requestAnimationFrame(tick);
        }
        window.requestAnimationFrame(tick);
    }

    /* -------------------------------------------------- submit-with-progress */
    doc.querySelectorAll("form[data-busy]").forEach(function (form) {
        form.addEventListener("submit", function () {
            const overlay = doc.querySelector(form.getAttribute("data-busy"));
            if (overlay) overlay.hidden = false;
            form.querySelectorAll("button[type=submit]").forEach(function (button) {
                button.disabled = true;
                const label = button.getAttribute("data-busy-label");
                if (label) button.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>' + label;
            });
        });
    });

    /* ------------------------------------------------- copilot typing state */
    doc.querySelectorAll("form[data-typing]").forEach(function (form) {
        form.addEventListener("submit", function () {
            const typingEl = doc.querySelector(form.getAttribute("data-typing"));
            if (typingEl) typingEl.hidden = false;
        });
    });

    /* ------------------------------------------------------------- clipboard */
    doc.addEventListener("click", function (event) {
        const button = event.target.closest("[data-copy]");
        if (!button) return;
        const selector = button.getAttribute("data-copy");
        const source = selector ? doc.querySelector(selector) : null;
        const text = source ? (source.value || source.textContent || "").trim() : "";
        if (!text || !navigator.clipboard) return;
        navigator.clipboard.writeText(text).then(function () {
            const original = button.innerHTML;
            button.innerHTML = '<i class="bi bi-check2"></i>';
            window.setTimeout(function () { button.innerHTML = original; }, 1400);
        });
    });

    /* ------------------------------------------------------------ chart js */
    window.AegisCharts = {
        palette: {
            blue: "#FF5A4E",
            cyan: "#FF5A4E",
            ai: "#FF8178",
            violet: "#FF8178",
            gold: "#FF8178",
            success: "#F4F1EA",
            warning: "#FF8178",
            high: "#FF8178",
            critical: "#FF5A4E",
            muted: "#B8BDCA"
        },
        riskColors: ["#F4F1EA", "#FFB0A8", "#FF8178", "#FF5A4E", "#A9B0C3"],
        baseOptions: function () {
            return {
                responsive: true,
                maintainAspectRatio: false,
                animation: { duration: prefersReducedMotion ? 0 : (window.innerWidth < 768 ? 380 : 720) },
                plugins: {
                    legend: { labels: { color: "#B8BDCA", boxWidth: 12, font: { size: 11 } } },
                    tooltip: {
                        backgroundColor: "#1B2438",
                        borderColor: "#354158",
                        borderWidth: 1,
                        titleColor: "#F4F1EA",
                        bodyColor: "#D9D8D5"
                    }
                },
                scales: {
                    x: { ticks: { color: "#B8BDCA", font: { size: 11 } }, grid: { color: "rgba(74, 88, 114, 0.35)" } },
                    y: { ticks: { color: "#B8BDCA", font: { size: 11 } }, grid: { color: "rgba(74, 88, 114, 0.35)" }, beginAtZero: true }
                }
            };
        },
        doughnut: function () {
            const options = this.baseOptions();
            delete options.scales;
            options.cutout = "68%";
            return options;
        }
    };

    /* ------------------------------------------- live non-blocking form hints */
    function attachLiveHint(selector, evaluateFn) {
        const field = doc.querySelector(selector);
        if (!field) return;
        const hint = doc.createElement("div");
        hint.className = "form-text mt-1";
        field.insertAdjacentElement("afterend", hint);
        function update() {
            const val = (field.value || "").trim();
            if (!val) {
                hint.textContent = "";
                return;
            }
            hint.textContent = evaluateFn(val);
        }
        field.addEventListener("input", update);
    }

    attachLiveHint("#id_url", function (val) {
        if (/^https?:\/\//i.test(val) || /^[a-z0-9.-]+\.[a-z]{2,}/i.test(val)) {
            return /^http:\/\//i.test(val)
                ? "Unencrypted HTTP link detected â€” structural checks will inspect host and path."
                : "Valid URL structure ready for static analysis (never visited by server).";
        }
        return "Tip: Include full URL (e.g. https://example.com/verify).";
    });

    attachLiveHint("#id_upi_id", function (val) {
        if (/^[a-zA-Z0-9._-]{2,}@[a-zA-Z0-9.-]{2,}$/.test(val)) {
            return "Valid VPA handle format (name@provider) ready for handle & context checks.";
        }
        return "Tip: Enter a UPI ID in the format handle@bank (e.g. merchant@okaxis).";
    });

    /* ---------------------------------------------- shared depth and reveal */
    doc.querySelectorAll(".aegis-auth-form-panel form, .aegis-auth-wrap form").forEach(function (form) {
        if (!form.querySelector(".is-invalid")) return;
        form.classList.add("aegis-form-error");
        form.addEventListener("animationend", function () { form.classList.remove("aegis-form-error"); }, { once: true });
    });
    if (!prefersReducedMotion && !doc.body.classList.contains("aegis-print-view")) {
        doc.body.classList.add("aegis-motion-ready");
        const revealTargets = doc.querySelectorAll(
            ".aegis-section-head, .aegis-card, .aegis-stat, .aegis-callout, .aegis-table-wrap, .accordion-item, .aegis-step, .aegis-auth-card, .aegis-dashboard-welcome, .aegis-scanner-header"
        );
        if ("IntersectionObserver" in window) {
            const revealObserver = new IntersectionObserver(function (entries) {
                entries.forEach(function (entry) {
                    if (!entry.isIntersecting) return;
                    entry.target.classList.add("is-visible");
                    revealObserver.unobserve(entry.target);
                });
            }, { threshold: 0.08, rootMargin: "0px 0px -30px 0px" });
            revealTargets.forEach(function (item, index) {
                if (!item.getClientRects().length || item.closest("[hidden]")) return;
                item.setAttribute("data-aegis-reveal", "");
                item.style.transitionDelay = Math.min(index % 6, 5) * 45 + "ms";
                revealObserver.observe(item);
            });

            const ambientMotion = doc.querySelectorAll(".aegis-home-particles, .aegis-hero-shield3d, .aegis-auth-orbit, .aegis-scanner-header, .aegis-chat-log, .aegis-typing, .aegis-error-card, .aegis-card, .aegis-stat, .aegis-table-wrap, .aegis-callout, .aegis-empty");
            const motionObserver = new IntersectionObserver(function (entries) {
                entries.forEach(function (entry) {
                    entry.target.classList.toggle("aegis-motion-paused", !entry.isIntersecting);
                });
            }, { threshold: 0.01 });
            ambientMotion.forEach(function (item) { motionObserver.observe(item); });
        } else {
            revealTargets.forEach(function (item) { item.classList.add("is-visible"); });
        }

        if (window.matchMedia && window.matchMedia("(hover: hover) and (pointer: fine)").matches) {
            doc.querySelectorAll(".aegis-card-hover, .aegis-stat, .aegis-hero-visual, .aegis-auth-card").forEach(function (surface) {
                surface.classList.add("aegis-tilt-surface");
                surface.addEventListener("pointermove", function (event) {
                    const rect = surface.getBoundingClientRect();
                    const x = (event.clientX - rect.left) / rect.width;
                    const y = (event.clientY - rect.top) / rect.height;
                    surface.style.setProperty("--tilt-x", ((.5 - y) * 3.2).toFixed(2) + "deg");
                    surface.style.setProperty("--tilt-y", ((x - .5) * 3.2).toFixed(2) + "deg");
                    surface.style.setProperty("--spot-x", (x * 100).toFixed(1) + "%");
                    surface.style.setProperty("--spot-y", (y * 100).toFixed(1) + "%");
                }, { passive: true });
                surface.addEventListener("pointerleave", function () {
                    surface.style.setProperty("--tilt-x", "0deg");
                    surface.style.setProperty("--tilt-y", "0deg");
                }, { passive: true });
            });
        }
    }
})();

}

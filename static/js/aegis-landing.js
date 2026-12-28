/* Landing-page progressive enhancement: tilting cards, real-data-safe demo and reveals. */
(function () {
    "use strict";

    const doc = document;
    const motionQuery = window.matchMedia("(prefers-reduced-motion: reduce)");
    const stage = doc.querySelector(".aegis-shield-stage");
    const cards = Array.from(doc.querySelectorAll(".aegis-landing-card"));
    const boxes = Array.from(doc.querySelectorAll(".aegis-demo-signal input"));
    const dial = doc.querySelector(".aegis-demo-dial");
    const scoreEl = doc.getElementById("aegisDemoScore");
    const bandEl = doc.getElementById("aegisDemoBand");

    if (stage && !motionQuery.matches && window.matchMedia("(hover: hover) and (pointer: fine)").matches) {
        stage.addEventListener("pointermove", function (event) {
            if (event.pointerType === "touch") return;
            const bounds = stage.getBoundingClientRect();
            stage.style.setProperty("--mx", String((event.clientX - bounds.left) / bounds.width * 2 - 1));
            stage.style.setProperty("--my", String((event.clientY - bounds.top) / bounds.height * 2 - 1));
        }, { passive: true });
        stage.addEventListener("pointerleave", function () {
            stage.style.setProperty("--mx", "0");
            stage.style.setProperty("--my", "0");
        }, { passive: true });

        cards.forEach(function (card) {
            card.addEventListener("pointermove", function (event) {
                if (event.pointerType === "touch") return;
                const bounds = card.getBoundingClientRect();
                const x = (event.clientX - bounds.left) / bounds.width;
                const y = (event.clientY - bounds.top) / bounds.height;
                card.style.setProperty("--card-ry", ((x - .5) * 10) + "deg");
                card.style.setProperty("--card-rx", ((.5 - y) * 8) + "deg");
                card.style.setProperty("--card-light-x", (x * 100) + "%");
                card.style.setProperty("--card-light-y", (y * 100) + "%");
            }, { passive: true });
            card.addEventListener("pointerleave", function () {
                ["--card-rx", "--card-ry", "--card-light-x", "--card-light-y"].forEach(function (property) {
                    card.style.removeProperty(property);
                });
            }, { passive: true });
        });
    }

    function updateIllustration() {
        if (!dial || !scoreEl || !bandEl) return;
        const total = Math.min(100, boxes.reduce(function (sum, box) {
            return sum + (box.checked ? (Number(box.value) || 0) : 0);
        }, 0));
        dial.style.setProperty("--dial-score", String(total));
        scoreEl.textContent = String(total);
        bandEl.textContent = total >= 70 ? dial.dataset.bandCritical : total >= 45 ? dial.dataset.bandHigh : total >= 20 ? dial.dataset.bandMedium : dial.dataset.bandLow;
    }
    boxes.forEach(function (box) { box.addEventListener("change", updateIllustration); });
    updateIllustration();

    const landing = doc.querySelector(".aegis-landing-page");
    if (landing && !motionQuery.matches && "IntersectionObserver" in window) {
        const reveals = landing.querySelectorAll(".aegis-reveal");
        landing.classList.add("aegis-motion-ready");
        const observer = new IntersectionObserver(function (entries) {
            entries.forEach(function (entry) {
                if (entry.isIntersecting) {
                    entry.target.classList.add("is-visible");
                    observer.unobserve(entry.target);
                }
            });
        }, { threshold: .12, rootMargin: "0px 0px -36px 0px" });
        reveals.forEach(function (element) { observer.observe(element); });
    }
})();

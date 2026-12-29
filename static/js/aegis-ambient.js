/* Ambient particle field, perspective floor and mouse glow ported from the
   approved aegis-preview.html. This canvas is 2D; the shield remains the
   single WebGL canvas on screens that show it. */
(function () {
    "use strict";

    const doc = document;
    const body = doc.body;
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!body || body.classList.contains("aegis-print-view") || doc.querySelector(".aegis-ambient-layer")) return;

    const layer = doc.createElement("div");
    layer.className = "aegis-ambient-layer";
    layer.setAttribute("aria-hidden", "true");

    const canvas = doc.createElement("canvas");
    canvas.className = "aegis-ambient-canvas";
    const orbs = doc.createElement("div");
    orbs.className = "aegis-ambient-orbs";
    [[90, "78%", "8%", "9s"], [46, "22%", "72%", "7s"], [130, "62%", "78%", "12s"], [30, "45%", "12%", "6s"]].forEach(function (item) {
        const orb = doc.createElement("i");
        orb.style.setProperty("--orb-size", item[0] + "px");
        orb.style.setProperty("--orb-x", item[1]);
        orb.style.setProperty("--orb-y", item[2]);
        orb.style.setProperty("--orb-time", item[3]);
        orbs.appendChild(orb);
    });

    const glow = doc.createElement("div");
    glow.className = "aegis-ambient-glow";
    layer.append(canvas, orbs, glow);
    body.insertBefore(layer, body.firstChild);

    let context;
    try { context = canvas.getContext("2d", { alpha: true, desynchronized: true }); } catch (error) { context = null; }
    if (!context) body.classList.add("aegis-ambient-fallback");

    const finePointer = window.matchMedia("(hover: hover) and (pointer: fine)").matches;
    const smallScreen = window.matchMedia("(max-width: 700px)").matches;
    const isLanding = !!doc.querySelector(".aegis-landing-page");
    const count = isLanding ? 0 : (smallScreen ? 42 : 88);
    const particles = Array.from({ length: count }, function () {
        return { x: Math.random() * 2 - 1, y: Math.random() * 2 - 1, z: .05 + Math.random() * .95, speed: .0013 + Math.random() * .0012 };
    });
    let width = 0;
    let height = 0;
    let scale = 1;
    let mouseX = 0;
    let mouseY = 0;
    let frame = null;
    let seen = true;
    let last = 0;

    function resize() {
        width = Math.max(1, window.innerWidth);
        height = Math.max(1, window.innerHeight);
        scale = Math.min(window.devicePixelRatio || 1, smallScreen ? .85 : 1.15);
        canvas.width = Math.round(width * scale);
        canvas.height = Math.round(height * scale);
        if (context) context.setTransform(scale, 0, 0, scale, 0, 0);
        if (reduced) draw(0, true);
    }

    function draw(now, staticFrame) {
        if (!context) return;
        context.clearRect(0, 0, width, height);
        const horizon = height * .61;
        const shiftX = mouseX * 34;
        context.lineWidth = 1;
        context.strokeStyle = "rgba(255,90,78,.105)";
        context.beginPath();
        for (let index = -8; index <= 8; index += 1) {
            context.moveTo(width / 2 - shiftX, horizon);
            context.lineTo(width / 2 + index * width * .19, height);
        }
        const offset = staticFrame ? .58 : (now / 1800) % 1;
        for (let index = 0; index < 9; index += 1) {
            const depth = ((index / 9 + offset) % 1) ** 2.05;
            const y = horizon + (height - horizon) * depth;
            context.moveTo(0, y);
            context.lineTo(width, y);
        }
        context.stroke();

        particles.forEach(function (particle, index) {
            if (!staticFrame) particle.z -= particle.speed;
            if (particle.z < .055) particle.z = 1;
            const depth = .34 / particle.z;
            const x = width / 2 + (particle.x - mouseX * .24) * width * .46 * depth;
            const y = height / 2 + (particle.y - mouseY * .24) * height * .44 * depth;
            const alpha = Math.max(.07, (1 - particle.z) * .54);
            context.beginPath();
            context.arc(x, y, Math.min(2.1, .55 + depth * .45), 0, Math.PI * 2);
            context.fillStyle = index % 4 === 0 ? "rgba(255,90,78," + alpha + ")" : "rgba(244,241,234," + alpha + ")";
            context.fill();
        });
    }

    function stop() {
        if (frame !== null) window.cancelAnimationFrame(frame);
        frame = null;
    }

    function loop(now) {
        frame = null;
        if (!seen || doc.hidden) return;
        if (!last || now - last >= 32) {
            draw(now, false);
            last = now;
        }
        if (!reduced) frame = window.requestAnimationFrame(loop);
    }

    function start() {
        if (reduced) { draw(0, true); return; }
        if (seen && !doc.hidden && frame === null) frame = window.requestAnimationFrame(loop);
    }

    resize();
    window.addEventListener("resize", resize, { passive: true });
    if (finePointer && !reduced) {
        window.addEventListener("pointermove", function (event) {
            mouseX = event.clientX / width - .5;
            mouseY = event.clientY / height - .5;
            glow.style.transform = "translate3d(" + event.clientX + "px," + event.clientY + "px,0) translate(-50%,-50%)";
        }, { passive: true });
    } else {
        glow.hidden = true;
    }

    if ("IntersectionObserver" in window) {
        new IntersectionObserver(function (entries) {
            seen = entries[0].isIntersecting;
            if (seen) start(); else stop();
        }, { threshold: .01 }).observe(layer);
    }
    doc.addEventListener("visibilitychange", function () { if (doc.hidden) stop(); else start(); });
    start();
})();

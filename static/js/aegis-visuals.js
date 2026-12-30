/* ==========================================================================
   AEGIS AI — Internal Console 3D Visuals, Animations & Shell Controller
   Zero external library failure risk: raw WebGL + Canvas2D + SVG + CSS motion.
   Respects prefers-reduced-motion and pauses when tab hidden or offscreen.
   ========================================================================== */
(function () {
    "use strict";

    var body = document.body;
    if (!body || !body.classList.contains("aegis-app")) return;

    var reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var pointer = { x: 0, y: 0 };
    var finePointer = window.matchMedia("(hover: hover) and (pointer: fine)").matches;

    if (finePointer) {
        window.addEventListener("pointermove", function (e) {
            pointer.x = (e.clientX / Math.max(1, window.innerWidth)) * 2 - 1;
            pointer.y = (e.clientY / Math.max(1, window.innerHeight)) * 2 - 1;
        }, { passive: true });
    }

    /* ---------------------------------------------------- 1. Sidebar Drawer */
    var toggleBtn = document.querySelector("[data-aegis-menu-toggle]");
    var closeBtn = document.querySelector("[data-aegis-sidebar-close]");
    var backdrop = document.querySelector(".aegis-sidebar-backdrop");
    var navScroll = document.querySelector(".aegis-sidebar-nav");

    function setSidebar(open) {
        body.classList.toggle("aegis-sidebar-open", open);
        if (toggleBtn) toggleBtn.setAttribute("aria-expanded", open ? "true" : "false");
    }

    if (toggleBtn) toggleBtn.addEventListener("click", function () {
        setSidebar(!body.classList.contains("aegis-sidebar-open"));
    });
    if (closeBtn) closeBtn.addEventListener("click", function () { setSidebar(false); });
    if (backdrop) backdrop.addEventListener("click", function () { setSidebar(false); });
    document.addEventListener("keydown", function (e) {
        if (e.key === "Escape" && body.classList.contains("aegis-sidebar-open")) setSidebar(false);
    });
    if (navScroll) {
        try {
            var saved = window.sessionStorage.getItem("aegis_console_nav_scroll");
            if (saved) navScroll.scrollTop = parseInt(saved, 10) || 0;
            navScroll.addEventListener("scroll", function () {
                window.sessionStorage.setItem("aegis_console_nav_scroll", String(navScroll.scrollTop));
            }, { passive: true });
        } catch (err) { /* ignore storage errors */ }
    }

    /* --------------------------------------- 2. Dashboard 3D WebGL Shield */
    function initDashboardShield() {
        var host = document.querySelector("[data-ag-shield]");
        if (!host) return;
        var cv = document.createElement("canvas");
        cv.setAttribute("aria-hidden", "true");
        cv.style.width = "100%";
        cv.style.height = "100%";
        var gl = null;
        try {
            gl = cv.getContext("webgl", { premultipliedAlpha: true, antialias: false, powerPreference: "low-power" });
        } catch (e) { gl = null; }
        if (!gl) return;

        var fs = "precision highp float;" +
            "uniform vec2 R;uniform float T;uniform vec2 M;mat3 rot;" +
            "float sh0(vec2 p){float x=abs(p.x),y=p.y;float d=y>.15?x-.82:length(vec2(x+.52,y-.15))-1.34;vec2 q=vec2(d,y-.9);return length(max(q,0.))+min(max(q.x,q.y),0.);}" +
            "float sh(vec2 p){return sh0(p*1.13)/1.13-.1;}" +
            "float map(vec3 p){float d=sh(p.xy);vec2 e=vec2(p.x/.95,(p.y+.05)/1.2);float k=clamp(1.-dot(e,e),0.,1.);float h=.1+.22*k;vec2 w=vec2(d+.07,abs(p.z)-h+.07);return length(max(w,0.))+min(max(w.x,w.y),0.)-.07;}" +
            "vec3 nor(vec3 p){vec2 e=vec2(.004,-.004);return normalize(e.xyy*map(p+e.xyy)+e.yyx*map(p+e.yyx)+e.yxy*map(p+e.yxy)+e.xxx*map(p+e.xxx));}" +
            "vec3 env(vec3 d){vec3 c=mix(vec3(.03,.05,.10),vec3(.13,.19,.33),d.y*.5+.5);vec3 co=vec3(1.,.353,.306),pe=vec3(.957,.945,.918),bl=vec3(.545,.663,.851);" +
            "c+=co*1.55*pow(max(dot(d,normalize(vec3(-.8,-.45,.35))),0.),9.);" +
            "c+=co*2.0*pow(max(dot(d,normalize(vec3(.95,.1,-.25))),0.),14.);" +
            "c+=bl*1.2*pow(max(dot(d,normalize(vec3(-.4,.8,.45))),0.),22.);" +
            "c+=pe*1.1*pow(max(dot(d,normalize(vec3(-.45,.75,.5))),0.),38.);" +
            "c+=co*.75*smoothstep(.08,.0,abs(d.y+.58));return c;}" +
            "float seg(vec2 p,vec2 a,vec2 b){vec2 pa=p-a,ba=b-a;return length(pa-ba*clamp(dot(pa,ba)/dot(ba,ba),0.,1.));}" +
            "float chk(vec2 p){return min(seg(p,vec2(-.34,.08),vec2(-.08,-.19)),seg(p,vec2(-.08,-.19),vec2(.38,.33)));}" +
            "void main(){" +
            "vec2 uv=(gl_FragCoord.xy*2.-R)/R.y;" +
            "float a=sin(T*.55)*.45+M.x*.42,b=sin(T*.4)*.1-M.y*.22;" +
            "rot=mat3(cos(a),0.,sin(a),0.,1.,0.,-sin(a),0.,cos(a))*mat3(1.,0.,0.,0.,cos(b),-sin(b),0.,sin(b),cos(b));" +
            "vec3 ro=vec3(0.,0.,4.1),rd=normalize(vec3(uv,-2.65));ro=ro*rot;rd=rd*rot;ro.y-=sin(T*.9)*.05;" +
            "float t=2.5,near=9.;bool hit=false;" +
            "for(int i=0;i<84;i++){float d=map(ro+rd*t);near=min(near,d);if(d<.002){hit=true;break;}t+=d*.8;if(t>6.)break;}" +
            "vec3 co=vec3(1.,.353,.306),bl=vec3(.545,.663,.851);vec4 o=vec4(0.);" +
            "if(hit){vec3 p=ro+rd*t,n=nor(p);float f=.15+.85*pow(1.-max(dot(-rd,n),0.),3.);" +
            "vec3 r=refract(rd,n,1./1.42),q=p-n*.008;float glow=0.;" +
            "for(int i=0;i<36;i++){float d=-map(q);if(d<.002)break;float s=max(d*.85,.016);q+=r*s;float k=chk(q.xy);glow+=s*(exp(-k*k*850.)*14.+exp(-k*14.)*1.2)*exp(-q.z*q.z*120.);}" +
            "vec3 n2=-nor(q),out_=refract(r,n2,1.42);if(dot(out_,out_)<.01)out_=reflect(r,n2);" +
            "vec3 c=mix(env(rot*out_)*vec3(.95,.98,1.08),env(rot*reflect(rd,n)),clamp(f,0.,1.))+co*glow*1.55;" +
            "vec3 wn=rot*n,wv=rot*(-rd),L=normalize(vec3(-.55,.65,.7));" +
            "c+=vec3(.957,.945,.918)*pow(max(dot(wn,normalize(L+wv)),0.),56.)*.85;" +
            "c+=co*.52*exp(-abs(sh(p.xy)+.11)*52.);" +
            "float sc=p.y-(mod(T*.6,3.2)-1.6);c+=co*exp(-sc*sc*420.)*.55;o=vec4(c,1.);" +
            "}else{float g=exp(-near*8.5)*.48;o=vec4(mix(co,bl,.25)*g,g);}" +
            "vec2 e=vec2(uv.x,(uv.y+.02-uv.x*.12)*3.5);float rr=abs(length(e)-1.1);" +
            "float an=atan(e.y,e.x);float tail=pow(fract((an-T*.9)/6.2831),5.);" +
            "float ring=exp(-rr*rr*1400.)*(.2+tail*1.15)*smoothstep(1.06,.82,abs(uv.x));" +
            "if(!(hit&&e.y>0.)){o.rgb+=mix(bl,co,.65)*ring;o.a=clamp(o.a+ring,0.,1.);}" +
            "gl_FragColor=vec4(min(o.rgb,vec3(o.a)),o.a);}";

        function compile(type, src) {
            var s = gl.createShader(type);
            gl.shaderSource(s, src);
            gl.compileShader(s);
            return gl.getShaderParameter(s, gl.COMPILE_STATUS) ? s : null;
        }
        var vs = compile(gl.VERTEX_SHADER, "attribute vec2 p;void main(){gl_Position=vec4(p,0.,1.);}");
        var fsh = compile(gl.FRAGMENT_SHADER, fs);
        if (!vs || !fsh) return;
        var pr = gl.createProgram();
        gl.attachShader(pr, vs);
        gl.attachShader(pr, fsh);
        gl.linkProgram(pr);
        if (!gl.getProgramParameter(pr, gl.LINK_STATUS)) return;
        gl.useProgram(pr);
        gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
        gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
        var loc = gl.getAttribLocation(pr, "p");
        gl.enableVertexAttribArray(loc);
        gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);
        var uR = gl.getUniformLocation(pr, "R");
        var uT = gl.getUniformLocation(pr, "T");
        var uM = gl.getUniformLocation(pr, "M");

        host.appendChild(cv);
        host.classList.add("live");

        var dpr = Math.min(window.devicePixelRatio || 1, 1.25);
        var mx = 0, my = 0, seen = true, last = 0, raf = null;

        function draw(ms) {
            if (gl.isContextLost()) return;
            var w = Math.max(1, Math.round(cv.clientWidth * dpr));
            var h = Math.max(1, Math.round(cv.clientHeight * dpr));
            if (cv.width !== w || cv.height !== h) {
                cv.width = w;
                cv.height = h;
                gl.viewport(0, 0, w, h);
            }
            mx += (pointer.x - mx) * 0.06;
            my += (pointer.y - my) * 0.06;
            gl.uniform2f(uR, w, h);
            gl.uniform1f(uT, reducedMotion ? 0.65 : ms / 1000);
            gl.uniform2f(uM, reducedMotion ? 0 : mx, reducedMotion ? 0 : my);
            gl.drawArrays(gl.TRIANGLES, 0, 3);
        }

        function loop(ms) {
            raf = null;
            if (!seen || document.hidden) return;
            if (!last || ms - last >= 33) {
                draw(ms);
                last = ms;
            }
            if (!reducedMotion) raf = requestAnimationFrame(loop);
        }

        function start() {
            if (reducedMotion) { draw(0); return; }
            if (seen && !document.hidden && raf === null) raf = requestAnimationFrame(loop);
        }

        if ("IntersectionObserver" in window) {
            new IntersectionObserver(function (entries) {
                seen = entries[0].isIntersecting;
                if (seen) start();
            }).observe(host);
        }
        document.addEventListener("visibilitychange", function () { if (!document.hidden) start(); });
        start();
    }

    /* ------------------------------------------- 3. AI Assistant 3D Orb */
    function initAIOrbs() {
        var canvases = document.querySelectorAll("[data-ag-ai-orb]");
        canvases.forEach(function (cv) {
            var ctx = cv.getContext("2d");
            if (!ctx) return;
            var size = 148;
            var dpr = Math.min(window.devicePixelRatio || 1, 2);
            cv.width = size * dpr;
            cv.height = size * dpr;
            ctx.scale(dpr, dpr);

            var nodes = [];
            var N = 34;
            for (var i = 0; i < N; i++) {
                var phi = Math.acos(1 - (2 * (i + 0.5)) / N);
                var theta = Math.PI * (1 + Math.sqrt(5)) * i;
                nodes.push({
                    x: Math.sin(phi) * Math.cos(theta),
                    y: Math.sin(phi) * Math.sin(theta),
                    z: Math.cos(phi)
                });
            }

            var t = 0;
            function frame() {
                ctx.clearRect(0, 0, size, size);
                var cx = size / 2, cy = size / 2, R = 48;

                // Outer volumetric halo
                var halo = ctx.createRadialGradient(cx, cy, 6, cx, cy, 70);
                halo.addColorStop(0, "rgba(255, 90, 78, 0.42)");
                halo.addColorStop(0.55, "rgba(139, 169, 217, 0.14)");
                halo.addColorStop(1, "rgba(8, 13, 24, 0)");
                ctx.fillStyle = halo;
                ctx.beginPath();
                ctx.arc(cx, cy, 70, 0, Math.PI * 2);
                ctx.fill();

                // Inner luminous core
                var core = ctx.createRadialGradient(cx - 12, cy - 12, 4, cx, cy, R);
                core.addColorStop(0, "rgba(244, 241, 234, 0.92)");
                core.addColorStop(0.32, "rgba(255, 90, 78, 0.72)");
                core.addColorStop(0.76, "rgba(28, 39, 68, 0.85)");
                core.addColorStop(1, "rgba(8, 13, 24, 0.95)");
                ctx.fillStyle = core;
                ctx.beginPath();
                ctx.arc(cx, cy, R + Math.sin(t * 1.8) * 1.8, 0, Math.PI * 2);
                ctx.fill();

                // Rotating 3D lattice sphere
                var ry = t * 0.45 + pointer.x * 0.5;
                var rx = t * 0.25 + pointer.y * 0.3;
                var cyr = Math.cos(ry), syr = Math.sin(ry);
                var cxr = Math.cos(rx), sxr = Math.sin(rx);

                var proj = nodes.map(function (n) {
                    var x1 = n.x * cyr - n.z * syr;
                    var z1 = n.x * syr + n.z * cyr;
                    var y2 = n.y * cxr - z1 * sxr;
                    var z2 = n.y * sxr + z1 * cxr;
                    return { x: cx + x1 * (R + 6), y: cy + y2 * (R + 6), z: z2 };
                });

                ctx.lineWidth = 0.75;
                for (var i = 0; i < proj.length; i++) {
                    for (var j = i + 1; j < proj.length; j++) {
                        var dx = proj[i].x - proj[j].x;
                        var dy = proj[i].y - proj[j].y;
                        var dist = Math.sqrt(dx * dx + dy * dy);
                        if (dist < 38) {
                            var a = (1 - dist / 38) * 0.35 * ((proj[i].z + proj[j].z + 2) / 4);
                            ctx.strokeStyle = "rgba(244, 241, 234, " + a.toFixed(3) + ")";
                            ctx.beginPath();
                            ctx.moveTo(proj[i].x, proj[i].y);
                            ctx.lineTo(proj[j].x, proj[j].y);
                            ctx.stroke();
                        }
                    }
                }
                proj.forEach(function (p) {
                    var depth = (p.z + 1) / 2;
                    ctx.fillStyle = p.z > 0.2 ? "rgba(255, 130, 120, " + (0.4 + depth * 0.6).toFixed(2) + ")" : "rgba(139, 169, 217, " + (0.25 + depth * 0.45).toFixed(2) + ")";
                    ctx.beginPath();
                    ctx.arc(p.x, p.y, 1.3 + depth * 1.4, 0, Math.PI * 2);
                    ctx.fill();
                });

                // Orbit ring
                ctx.save();
                ctx.translate(cx, cy);
                ctx.rotate(-0.35 + Math.sin(t * 0.6) * 0.08);
                ctx.strokeStyle = "rgba(255, 90, 78, 0.55)";
                ctx.lineWidth = 1.4;
                ctx.beginPath();
                ctx.ellipse(0, 0, 62, 16, 0, 0, Math.PI * 2);
                ctx.stroke();
                var dotAngle = t * 1.4;
                ctx.fillStyle = "#F4F1EA";
                ctx.beginPath();
                ctx.arc(Math.cos(dotAngle) * 62, Math.sin(dotAngle) * 16, 2.8, 0, Math.PI * 2);
                ctx.fill();
                ctx.restore();

                t += 0.025;
                if (!reducedMotion && !document.hidden) requestAnimationFrame(frame);
            }
            frame();
        });
    }

    /* ------------------------------------ 4. Scanner Header Visualizations */
    function initScannerVisuals() {
        var boxes = document.querySelectorAll("[data-ag-scanner-viz]");
        boxes.forEach(function (box) {
            var kind = box.getAttribute("data-ag-scanner-viz");
            var cv = document.createElement("canvas");
            var w = 112, h = 76, dpr = Math.min(window.devicePixelRatio || 1, 2);
            cv.width = w * dpr;
            cv.height = h * dpr;
            cv.style.width = w + "px";
            cv.style.height = h + "px";
            cv.setAttribute("aria-hidden", "true");
            var ctx = cv.getContext("2d");
            if (!ctx) return;
            ctx.scale(dpr, dpr);
            box.innerHTML = "";
            box.appendChild(cv);

            var t = 0;
            function draw() {
                ctx.clearRect(0, 0, w, h);
                if (kind === "message") {
                    // Animated text lines + coral inspection beam
                    var widths = [74, 58, 82, 46];
                    widths.forEach(function (lw, i) {
                        var y = 16 + i * 14;
                        ctx.fillStyle = i === 2 ? "rgba(255, 90, 78, 0.32)" : "rgba(139, 169, 217, 0.28)";
                        ctx.beginPath();
                        ctx.roundRect(14, y, lw, 6, 3);
                        ctx.fill();
                    });
                    var sy = 10 + ((Math.sin(t * 2.2) + 1) / 2) * 52;
                    ctx.fillStyle = "rgba(255, 90, 78, 0.9)";
                    ctx.fillRect(10, sy, 92, 2);
                    ctx.fillStyle = "rgba(255, 90, 78, 0.16)";
                    ctx.fillRect(10, Math.max(8, sy - 10), 92, 10);
                } else if (kind === "url") {
                    // Domain radar rings + sweeping beam
                    var cx = 56, cy = 38;
                    [12, 22, 32].forEach(function (r) {
                        ctx.strokeStyle = "rgba(139, 169, 217, 0.26)";
                        ctx.lineWidth = 1;
                        ctx.beginPath();
                        ctx.arc(cx, cy, r, 0, Math.PI * 2);
                        ctx.stroke();
                    });
                    ctx.save();
                    ctx.translate(cx, cy);
                    ctx.rotate(t * 1.8);
                    ctx.fillStyle = "rgba(255, 90, 78, 0.38)";
                    ctx.beginPath();
                    ctx.moveTo(0, 0);
                    ctx.arc(0, 0, 32, -0.45, 0);
                    ctx.closePath();
                    ctx.fill();
                    ctx.restore();
                    ctx.fillStyle = "#FF5A4E";
                    ctx.beginPath();
                    ctx.arc(cx + 15, cy - 12, 3, 0, Math.PI * 2);
                    ctx.fill();
                    ctx.fillStyle = "#8BA9D9";
                    ctx.beginPath();
                    ctx.arc(cx - 14, cy + 8, 2.5, 0, Math.PI * 2);
                    ctx.fill();
                } else if (kind === "screenshot") {
                    // Image frame + OCR bounding box + scanline
                    ctx.strokeStyle = "rgba(139, 169, 217, 0.45)";
                    ctx.lineWidth = 1.5;
                    ctx.strokeRect(18, 12, 76, 52);
                    ctx.fillStyle = "rgba(139, 169, 217, 0.16)";
                    ctx.fillRect(26, 20, 26, 14);
                    ctx.fillRect(58, 20, 28, 6);
                    ctx.fillRect(58, 30, 22, 6);
                    ctx.fillRect(26, 42, 60, 12);
                    var oy = 14 + ((Math.sin(t * 2) + 1) / 2) * 46;
                    ctx.strokeStyle = "#FF5A4E";
                    ctx.lineWidth = 2;
                    ctx.beginPath();
                    ctx.moveTo(14, oy);
                    ctx.lineTo(98, oy);
                    ctx.stroke();
                } else if (kind === "upi") {
                    // Rotating 3D payment shield coin
                    var sx = Math.cos(t * 1.6);
                    ctx.save();
                    ctx.translate(56, 38);
                    ctx.scale(Math.max(0.22, Math.abs(sx)), 1);
                    var grad = ctx.createLinearGradient(-22, -22, 22, 22);
                    grad.addColorStop(0, "#F4F1EA");
                    grad.addColorStop(0.55, "#FF5A4E");
                    grad.addColorStop(1, "#9E2A23");
                    ctx.fillStyle = grad;
                    ctx.beginPath();
                    ctx.arc(0, 0, 22, 0, Math.PI * 2);
                    ctx.fill();
                    ctx.fillStyle = "#080D18";
                    ctx.font = "700 22px Manrope, sans-serif";
                    ctx.textAlign = "center";
                    ctx.textBaseline = "middle";
                    ctx.fillText("₹", 0, 1);
                    ctx.restore();
                    ctx.strokeStyle = "rgba(139, 169, 217, 0.45)";
                    ctx.lineWidth = 1.2;
                    ctx.beginPath();
                    ctx.ellipse(56, 38, 38, 12, -0.25, 0, Math.PI * 2);
                    ctx.stroke();
                } else if (kind === "qr") {
                    // QR matrix with sweeping laser line
                    var ox = 32, oy2 = 14, cell = 8;
                    for (var r = 0; r < 6; r++) {
                        for (var c = 0; c < 6; c++) {
                            var on = ((r + c * 3 + (r === 0 || r === 5 || c === 0 || c === 5 ? 1 : 0)) % 2 === 0);
                            if (on) {
                                ctx.fillStyle = ((r < 2 && c < 2) || (r < 2 && c > 3) || (r > 3 && c < 2)) ? "#FF5A4E" : "rgba(244, 241, 234, 0.72)";
                                ctx.fillRect(ox + c * cell + 1, oy2 + r * cell + 1, cell - 2, cell - 2);
                            }
                        }
                    }
                    var qy = 12 + ((Math.sin(t * 2.5) + 1) / 2) * 50;
                    ctx.fillStyle = "#FF5A4E";
                    ctx.fillRect(24, qy, 64, 2.2);
                } else {
                    // Voice harmonic waveform
                    for (var b = 0; b < 14; b++) {
                        var amp = 10 + Math.abs(Math.sin(t * 3.1 + b * 0.55)) * 36;
                        ctx.fillStyle = b % 3 === 0 ? "#FF5A4E" : "#8BA9D9";
                        ctx.beginPath();
                        ctx.roundRect(14 + b * 6.2, 38 - amp / 2, 3.8, amp, 2);
                        ctx.fill();
                    }
                }
                t += 0.03;
                if (!reducedMotion && !document.hidden) requestAnimationFrame(draw);
            }
            draw();
        });
    }

    /* -------------------------------------- 5. Circular Risk Gauge Animation */
    function initRiskGauges() {
        var gauges = document.querySelectorAll("[data-ag-risk-gauge]");
        gauges.forEach(function (gauge) {
            var score = Math.max(0, Math.min(100, parseFloat(gauge.getAttribute("data-ag-score")) || 0));
            var circle = gauge.querySelector(".aegis-risk-gauge-fill");
            var label = gauge.querySelector("[data-ag-score-label]");
            var r = circle ? parseFloat(circle.getAttribute("r")) : 72;
            var circ = 2 * Math.PI * r;
            if (circle) {
                circle.style.strokeDasharray = String(circ);
                circle.style.strokeDashoffset = String(reducedMotion ? circ * (1 - score / 100) : circ);
                if (!reducedMotion) {
                    requestAnimationFrame(function () {
                        requestAnimationFrame(function () {
                            circle.style.strokeDashoffset = String(circ * (1 - score / 100));
                        });
                    });
                }
            }
            if (label && !reducedMotion && score > 0) {
                var start = performance.now();
                var dur = 900;
                (function tick(now) {
                    var k = Math.min(1, (now - start) / dur);
                    var eased = 1 - Math.pow(1 - k, 3);
                    label.textContent = String(Math.round(score * eased));
                    if (k < 1) requestAnimationFrame(tick);
                })(start);
            }
        });
    }

    /* ------------------------------------ 6. Real Audio Waveform File Preview */
    function initAudioPreview() {
        var input = document.querySelector('input[type="file"][accept*="audio"], #id_audio');
        var canvas = document.getElementById("voiceWavePreview");
        if (!input || !canvas) return;
        input.addEventListener("change", function () {
            var file = input.files && input.files[0];
            if (!file) { canvas.hidden = true; return; }
            canvas.hidden = false;
            var AudioCtx = window.AudioContext || window.webkitAudioContext;
            if (!AudioCtx) return;
            file.arrayBuffer().then(function (buf) {
                var actx = new AudioCtx();
                return actx.decodeAudioData(buf).then(function (audioBuf) {
                    var data = audioBuf.getChannelData(0);
                    var w = canvas.clientWidth || 480;
                    var h = 64;
                    var dpr = Math.min(window.devicePixelRatio || 1, 2);
                    canvas.width = w * dpr;
                    canvas.height = h * dpr;
                    var ctx = canvas.getContext("2d");
                    ctx.scale(dpr, dpr);
                    ctx.clearRect(0, 0, w, h);
                    var bars = 72;
                    var step = Math.max(1, Math.floor(data.length / bars));
                    for (var i = 0; i < bars; i++) {
                        var sum = 0;
                        for (var j = 0; j < step; j++) sum += Math.abs(data[i * step + j] || 0);
                        var avg = sum / step;
                        var bh = Math.max(4, Math.min(h - 10, avg * h * 2.8));
                        ctx.fillStyle = i % 2 === 0 ? "#FF5A4E" : "#8BA9D9";
                        ctx.beginPath();
                        ctx.roundRect((i / bars) * w + 1, (h - bh) / 2, Math.max(2, w / bars - 2), bh, 2);
                        ctx.fill();
                    }
                    actx.close().catch(function () {});
                });
            }).catch(function () { canvas.hidden = true; });
        });
    }

    /* -------------------------------------- 7. Drag-over Upload Enhancement */
    function initDropzones() {
        document.querySelectorAll(".aegis-upload-drop").forEach(function (zone) {
            ["dragenter", "dragover"].forEach(function (ev) {
                zone.addEventListener(ev, function () { zone.classList.add("is-dragover"); });
            });
            ["dragleave", "drop"].forEach(function (ev) {
                zone.addEventListener(ev, function () { zone.classList.remove("is-dragover"); });
            });
        });
    }

    /* ------------------------------------ 8. Subtle Interactive Card Tilt */
    function initCardTilt() {
        if (reducedMotion || !finePointer) return;
        document.querySelectorAll(".aegis-tilt-target, .aegis-scanner-tile").forEach(function (card) {
            if (card.querySelector("form, table, input, textarea")) return;
            card.classList.add("ag-tilt");
            card.addEventListener("pointermove", function (e) {
                if (e.pointerType !== "mouse") return;
                var r = card.getBoundingClientRect();
                var x = (e.clientX - r.left) / Math.max(1, r.width);
                var y = (e.clientY - r.top) / Math.max(1, r.height);
                card.style.setProperty("--ry", ((x - 0.5) * 6).toFixed(2) + "deg");
                card.style.setProperty("--rx", ((0.5 - y) * 6).toFixed(2) + "deg");
                card.style.setProperty("--px", (x * 100).toFixed(1) + "%");
                card.style.setProperty("--py", (y * 100).toFixed(1) + "%");
            });
            card.addEventListener("pointerleave", function () {
                ["--rx", "--ry", "--px", "--py"].forEach(function (p) { card.style.removeProperty(p); });
            });
        });
    }

    initDashboardShield();
    initAIOrbs();
    initScannerVisuals();
    initRiskGauges();
    initAudioPreview();
    initDropzones();
    initCardTilt();
})();

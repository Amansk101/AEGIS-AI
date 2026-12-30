/* AEGIS AI — Shared Chart.js Theme & Helpers (matches Ink Navy / Pearl / Coral palette) */
(function () {
    "use strict";

    var palette = {
        coral: "#FF5A4E",
        coralSoft: "rgba(255, 90, 78, 0.22)",
        blue: "#8BA9D9",
        blueSoft: "rgba(139, 169, 217, 0.20)",
        cyan: "#38BDF8",
        cyanSoft: "rgba(56, 189, 248, 0.18)",
        gold: "#F59E0B",
        goldSoft: "rgba(245, 158, 11, 0.20)",
        emerald: "#22C55E",
        orange: "#FB923C",
        red: "#EF4444",
        slate: "#94A3B8",
        pearl: "#F4F1EA",
        muted: "rgba(244, 241, 234, 0.62)",
        grid: "rgba(244, 241, 234, 0.08)"
    };

    var riskColors = [
        palette.red,     // CRITICAL
        palette.orange,  // HIGH
        palette.gold,    // MEDIUM
        palette.emerald, // LOW
        palette.slate    // NEEDS_REVIEW
    ];

    function tooltipStyle() {
        return {
            backgroundColor: "rgba(11, 17, 32, 0.96)",
            titleColor: palette.pearl,
            bodyColor: "rgba(244, 241, 234, 0.85)",
            borderColor: "rgba(244, 241, 234, 0.18)",
            borderWidth: 1,
            padding: 10,
            cornerRadius: 10,
            displayColors: true,
            boxPadding: 4
        };
    }

    function baseOptions(overrides) {
        var opts = {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { mode: "index", intersect: false },
            plugins: {
                legend: {
                    display: false,
                    labels: {
                        color: palette.muted,
                        font: { family: "Manrope, Inter, system-ui, sans-serif", size: 12 },
                        usePointStyle: true,
                        boxWidth: 8
                    }
                },
                tooltip: tooltipStyle()
            },
            scales: {
                x: {
                    grid: { display: false },
                    border: { color: "rgba(244, 241, 234, 0.12)" },
                    ticks: {
                        color: palette.muted,
                        maxRotation: 0,
                        autoSkipPadding: 14,
                        font: { family: "Manrope, Inter, system-ui, sans-serif", size: 11 }
                    }
                },
                y: {
                    beginAtZero: true,
                    grid: { color: palette.grid },
                    border: { display: false },
                    ticks: {
                        color: palette.muted,
                        precision: 0,
                        font: { family: "Manrope, Inter, system-ui, sans-serif", size: 11 }
                    }
                }
            }
        };
        if (overrides) {
            Object.keys(overrides).forEach(function (k) { opts[k] = overrides[k]; });
        }
        return opts;
    }

    function doughnut() {
        return {
            responsive: true,
            maintainAspectRatio: false,
            cutout: "66%",
            plugins: {
                legend: {
                    position: "bottom",
                    labels: {
                        color: palette.muted,
                        padding: 14,
                        usePointStyle: true,
                        pointStyle: "circle",
                        boxWidth: 8,
                        font: { family: "Manrope, Inter, system-ui, sans-serif", size: 12 }
                    }
                },
                tooltip: tooltipStyle()
            }
        };
    }

    function horizontalBar() {
        var opts = baseOptions();
        opts.indexAxis = "y";
        opts.scales = {
            x: {
                beginAtZero: true,
                grid: { color: palette.grid },
                border: { display: false },
                ticks: { color: palette.muted, precision: 0, font: { family: "Manrope, Inter, system-ui, sans-serif", size: 11 } }
            },
            y: {
                grid: { display: false },
                border: { display: false },
                ticks: { color: palette.pearl, font: { family: "Manrope, Inter, system-ui, sans-serif", size: 12 } }
            }
        };
        return opts;
    }

    window.AegisCharts = {
        palette: palette,
        riskColors: riskColors,
        baseOptions: baseOptions,
        doughnut: doughnut,
        horizontalBar: horizontalBar
    };
})();

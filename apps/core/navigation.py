"""Navigation definitions shared by the public navbar and the app sidebar."""

MAIN_NAV = [
    {"label": "Home", "url_name": "core:landing"},
    {"label": "Features", "url_name": "core:features"},
    {"label": "How It Works", "url_name": "core:how_it_works"},
    {"label": "About", "url_name": "core:about"},
    {"label": "Security", "url_name": "core:security"},
]

USER_NAV = [
    {"label": "Dashboard", "url_name": "dashboard:home", "icon": "speedometer2", "group": "Overview"},
    {"label": "Scan Centre", "url_name": "scanner:centre", "icon": "shield-check", "group": "Overview"},
    {"label": "Scan History", "url_name": "scanner:history", "icon": "clock-history", "group": "Overview"},
    {"label": "Message Scanner", "url_name": "scanner:message", "icon": "chat-square-text", "group": "Scanners"},
    {"label": "URL Scanner", "url_name": "scanner:url", "icon": "link-45deg", "group": "Scanners"},
    {"label": "Screenshot Scanner", "url_name": "scanner:screenshot", "icon": "image", "group": "Scanners"},
    {"label": "UPI Shield", "url_name": "scanner:upi", "icon": "currency-rupee", "group": "Scanners"},
    {"label": "QR Security", "url_name": "scanner:qr", "icon": "qr-code-scan", "group": "Scanners"},
    {"label": "Voice Analyzer", "url_name": "scanner:voice", "icon": "mic", "group": "Scanners"},
    {"label": "AI Assistant", "url_name": "ai_assistant:home", "icon": "robot", "group": "Support"},
    {"label": "AI Conversations", "url_name": "ai_assistant:sessions", "icon": "chat-dots", "group": "Support"},
    {"label": "Reports", "url_name": "reports:index", "icon": "file-earmark-text", "group": "Support"},
    {"label": "Cyber Cases", "url_name": "cases:list", "icon": "briefcase", "group": "Support"},
    {"label": "Threat Graph", "url_name": "intelligence:graph", "icon": "diagram-3", "group": "Support"},
    {"label": "Report a Threat", "url_name": "intelligence:submit_report", "icon": "flag", "group": "Support"},
    {"label": "My Threat Reports", "url_name": "intelligence:my_reports", "icon": "shield-exclamation", "group": "Support"},
    {"label": "Notifications", "url_name": "notifications:list", "icon": "bell", "group": "Account"},
    {"label": "Profile", "url_name": "accounts:profile", "icon": "person-badge", "group": "Account"},
    {"label": "Account Security", "url_name": "accounts:security", "icon": "shield-lock", "group": "Account"},
]

STAFF_NAV = [
    {"label": "Admin Overview", "url_name": "dashboard:staff_home", "icon": "grid-1x2"},
    {"label": "User Management", "url_name": "dashboard:staff_users", "icon": "people"},
    {"label": "Scan Analytics", "url_name": "dashboard:staff_analytics", "icon": "bar-chart"},
    {"label": "Threat Indicators", "url_name": "intelligence:indicator_list", "icon": "database-check"},
    {"label": "User Threat Reports", "url_name": "intelligence:report_queue", "icon": "flag"},
    {"label": "Dataset Management", "url_name": "intelligence:dataset_list", "icon": "collection"},
    {"label": "AI Evaluation", "url_name": "intelligence:evaluation", "icon": "clipboard-data"},
    {"label": "AI Training Center", "url_name": "ml:training_center", "icon": "cpu"},
    {"label": "ML Datasets", "url_name": "ml:dataset_list", "icon": "database-add"},
    {"label": "ML Models", "url_name": "ml:model_list", "icon": "boxes"},
    {"label": "Model Evaluation", "url_name": "ml:model_evaluation", "icon": "graph-up-arrow"},
    {"label": "Audit Logs", "url_name": "audit:list", "icon": "journals"},
    {"label": "System Configuration", "url_name": "dashboard:staff_config", "icon": "sliders"},
]

package com.mobisafe.app.model

enum class Severity(val label: String, val rank: Int, val color: Int) {
    CRITICAL("CRITICAL", 4, 0xFFB71C1C.toInt()),
    HIGH("HIGH", 3, 0xFFD84315.toInt()),
    MEDIUM("MEDIUM", 2, 0xFFB26A00.toInt()),
    LOW("LOW", 1, 0xFF1565C0.toInt()),
    INFO("TIP", 0, 0xFF546E7A.toInt())
}

data class Action(val type: Type, val label: String, val arg: String? = null) {
    enum class Type {
        DELETE_FILE, QUARANTINE_FILE, IGNORE_FILE,
        UNINSTALL_APP, APP_INFO, OPEN_SETTINGS, OPEN_APP,
        RESTORE_QUARANTINE, DELETE_QUARANTINE
    }
}

data class Finding(
    val id: String,
    val title: String,
    val detail: String,
    val severity: Severity,
    val filePath: String? = null,
    val packageName: String? = null,
    val actions: List<Action> = emptyList()
)

data class ScanSummary(val filesScanned: Int, val findings: List<Finding>, val cancelled: Boolean)

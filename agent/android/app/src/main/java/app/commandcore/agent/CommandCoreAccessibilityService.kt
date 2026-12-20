package app.commandcore.agent

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.graphics.Path
import android.graphics.Rect
import android.os.Bundle
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import org.json.JSONArray
import org.json.JSONObject

/**
 * User-enabled Android AccessibilityService for rootless device control
 * (tap gestures, typing into focused fields, system navigation keys, and
 * reading visible UI elements). Disabled unless explicitly enabled by the user
 * in Android Settings → Accessibility → CommandCore Agent.
 */
class CommandCoreAccessibilityService : AccessibilityService() {
    companion object {
        @Volatile
        var instance: CommandCoreAccessibilityService? = null
            private set
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        // On-demand inspection via rootInActiveWindow.
    }

    override fun onInterrupt() = Unit

    override fun onDestroy() {
        if (instance === this) {
            instance = null
        }
        super.onDestroy()
    }

    fun tap(x: Float, y: Float): Boolean {
        val path = Path().apply { moveTo(x, y) }
        val stroke = GestureDescription.StrokeDescription(path, 0L, 60L)
        val gesture = GestureDescription.Builder().addStroke(stroke).build()
        return dispatchGesture(gesture, null, null)
    }

    fun typeText(text: String): Boolean {
        val root = rootInActiveWindow ?: return false
        val focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return false
        val args = Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text)
        }
        return focused.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
    }

    fun pressSystemKey(key: String): Boolean {
        val action = when (key.trim().uppercase()) {
            "BACK", "ESCAPE" -> GLOBAL_ACTION_BACK
            "HOME" -> GLOBAL_ACTION_HOME
            "RECENTS", "OVERVIEW" -> GLOBAL_ACTION_RECENTS
            "NOTIFICATIONS" -> GLOBAL_ACTION_NOTIFICATIONS
            "QUICK_SETTINGS" -> GLOBAL_ACTION_QUICK_SETTINGS
            "POWER_DIALOG" -> GLOBAL_ACTION_POWER_DIALOG
            else -> return false
        }
        return performGlobalAction(action)
    }

    fun inspectScreen(maxNodes: Int = 60): JSONObject {
        val root = rootInActiveWindow
        val nodes = JSONArray()
        if (root != null) {
            collectNodes(root, nodes, maxNodes)
        }
        return JSONObject()
            .put("accessibility_connected", true)
            .put("active_package", root?.packageName?.toString() ?: "unknown")
            .put("elements", nodes)
    }

    private fun collectNodes(node: AccessibilityNodeInfo, out: JSONArray, maxNodes: Int) {
        if (out.length() >= maxNodes) return
        val text = node.text?.toString()?.trim().orEmpty()
        val desc = node.contentDescription?.toString()?.trim().orEmpty()
        if (text.isNotEmpty() || desc.isNotEmpty() || node.isClickable || node.isEditable) {
            val rect = Rect()
            node.getBoundsInScreen(rect)
            out.put(
                JSONObject()
                    .put("text", text.take(120))
                    .put("desc", desc.take(120))
                    .put("clickable", node.isClickable)
                    .put("editable", node.isEditable)
                    .put("x", rect.centerX())
                    .put("y", rect.centerY())
            )
        }
        for (i in 0 until node.childCount) {
            val child = node.getChild(i) ?: continue
            collectNodes(child, out, maxNodes)
            if (out.length() >= maxNodes) break
        }
    }
}

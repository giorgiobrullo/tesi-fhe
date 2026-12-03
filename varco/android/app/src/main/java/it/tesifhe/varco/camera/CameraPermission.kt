package it.tesifhe.varco.camera

import android.Manifest
import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.NoPhotography
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LifecycleResumeEffect
import it.tesifhe.varco.ui.theme.brandButtonColors

/**
 * Camera access asked in context, the first time a camera screen opens. A denial is explained
 * with what the camera is for; while Android can still ask, «Consenti» asks again, otherwise
 * «Apri Impostazioni» leads to the app's settings. Coming back from Settings starts the camera
 * by itself. A camera turned off by a device policy offers no action, since none would help.
 * Drawn on the black camera screens, so its text is white.
 */
@Composable
fun CameraPermissionGate(
    purpose: String,
    modifier: Modifier = Modifier,
    /** Room left above the explanation for what the screen draws over it (its title), at least 88 dp. */
    clearTop: Dp = 88.dp,
    content: @Composable () -> Unit,
) {
    val context = LocalContext.current
    // Read from the system, never restored: a one-time permission may have lapsed meanwhile.
    var granted by remember { mutableStateOf(isGranted(context)) }
    // Denied once before, on another camera screen: the explanation comes first, not the system prompt again.
    val deniedBefore = remember { !granted && context.findActivity()?.shouldShowRequestPermissionRationale(Manifest.permission.CAMERA) == true }
    // Survives rotation, so turning the phone never asks twice.
    var asked by rememberSaveable { mutableStateOf(deniedBefore) }
    // The system request is on screen. Saved: the result comes back to the recreated screen
    // (rotation, theme) and clears it there.
    var pending by rememberSaveable { mutableStateOf(false) }
    var denied by rememberSaveable { mutableStateOf(deniedBefore) }
    // Whether Android would still show its request; false after a second denial.
    var canAsk by rememberSaveable { mutableStateOf(true) }
    val request = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { result ->
        pending = false
        granted = result
        denied = !result
        canAsk = canStillAsk(context)
    }
    LifecycleResumeEffect(Unit) {
        granted = isGranted(context)
        if (denied) canAsk = canStillAsk(context)
        onPauseOrDispose { }
    }
    LaunchedEffect(Unit) {
        if (!granted && !asked && !cameraDisabled(context)) {
            asked = true
            pending = true
            request.launch(Manifest.permission.CAMERA)
        }
    }
    when {
        granted && !cameraDisabled(context) -> content()
        cameraDisabled(context) -> Explanation(modifier, clearTop, "Fotocamera non disponibile",
            "La fotocamera è disattivata da un criterio del dispositivo, ad esempio del profilo di lavoro.", null, null)
        // The system request is on screen (or about to be).
        pending || (!denied && !asked) -> Unit
        else -> {
            // Denied, or asked before the process was ended and not granted since: explain and offer it again.
            Explanation(modifier, clearTop, "Accesso alla fotocamera disattivato", purpose,
                if (canAsk) "Consenti accesso" else "Apri Impostazioni") {
                if (canAsk) { pending = true; request.launch(Manifest.permission.CAMERA) }
                else context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.fromParts("package", context.packageName, null)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }
        }
    }
}

@Composable
private fun Explanation(modifier: Modifier, clearTop: Dp, title: String, detail: String, action: String?, onAction: (() -> Unit)?) {
    // Scrolls, and keeps clear of the bars and of the controls drawn over the camera screens (title,
    // bottom button), even with large text or in split screen.
    Column(modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState())
        .padding(start = 32.dp, end = 32.dp, top = maxOf(clearTop, 88.dp), bottom = 88.dp), Arrangement.Center, Alignment.CenterHorizontally) {
        Icon(Icons.Rounded.NoPhotography, null, Modifier.size(48.dp), tint = Color.White.copy(alpha = 0.8f))
        Text(title, Modifier.padding(top = 16.dp).semantics { heading(); liveRegion = LiveRegionMode.Polite },
            color = Color.White, style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center)
        Text(detail, Modifier.padding(top = 8.dp).widthIn(max = 420.dp), color = Color.White.copy(alpha = 0.75f),
            textAlign = TextAlign.Center)
        if (action != null && onAction != null) {
            Button(onAction, Modifier.padding(top = 24.dp).heightIn(min = 48.dp), colors = brandButtonColors()) { Text(action) }
        }
    }
}

private fun isGranted(context: Context) =
    ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

/**
 * Whether Android would still show its request. After a first «Non consentire» it offers a
 * rationale; after the second, it never asks again. A dialog only dismissed (Back, a tap outside)
 * shows no rationale either, so the first rationale seen is remembered: without one, it can still ask.
 */
private fun canStillAsk(context: Context): Boolean {
    val rationale = context.findActivity()?.shouldShowRequestPermissionRationale(Manifest.permission.CAMERA) == true
    val preferences = context.getSharedPreferences("camera-permission", Context.MODE_PRIVATE)
    if (rationale) preferences.edit().putBoolean("rationaleSeen", true).apply()
    return rationale || !preferences.getBoolean("rationaleSeen", false)
}

internal fun cameraDisabled(context: Context) =
    context.getSystemService(DevicePolicyManager::class.java)?.getCameraDisabled(null) == true

private tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}

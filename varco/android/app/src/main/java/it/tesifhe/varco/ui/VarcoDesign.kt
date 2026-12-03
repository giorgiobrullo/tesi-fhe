package it.tesifhe.varco.ui

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.util.LruCache
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Laptop
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.PhoneIphone
import androidx.compose.material.icons.rounded.TabletMac
import androidx.compose.material.icons.rounded.Smartphone
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.PlainTooltip
import androidx.compose.material3.TooltipAnchorPosition
import androidx.compose.material3.TooltipBox
import androidx.compose.material3.TooltipDefaults
import androidx.compose.material3.adaptive.currentWindowAdaptiveInfo
import androidx.compose.material3.rememberTooltipState
import androidx.window.core.layout.WindowSizeClass
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.foundation.clickable
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import it.tesifhe.varco.session.RoomIdentity
import it.tesifhe.varco.storage.LocalPortraitStore
import it.tesifhe.varco.ui.theme.Varco
import org.json.JSONObject
import java.security.MessageDigest
import java.util.Locale

/** The door from the app icon. The handle is cut out, so the mark works on any background. */
@Composable
fun VarcoMark(size: Dp, color: Color = MaterialTheme.colorScheme.primary, modifier: Modifier = Modifier) {
    Canvas(modifier.size(size).graphicsLayer { compositingStrategy = CompositingStrategy.Offscreen }.clearAndSetSemantics {}) {
        val w = this.size.width
        val h = this.size.height
        val line = w * 0.045f
        drawRoundRect(color, Offset(w * 0.27f, h * 0.20f), Size(w * 0.46f, h * 0.60f),
            CornerRadius(w * 0.04f), style = Stroke(line))
        drawPath(Path().apply {
            moveTo(w * 0.41f, h * 0.31f); lineTo(w * 0.645f, h * 0.26f)
            lineTo(w * 0.645f, h * 0.79f); lineTo(w * 0.41f, h * 0.74f); close()
        }, color)
        drawLine(color, Offset(w * 0.22f, h * 0.805f), Offset(w * 0.78f, h * 0.805f), line,
            cap = StrokeCap.Round)
        drawCircle(Color.Black, w * 0.018f, Offset(w * 0.60f, h * 0.52f), blendMode = BlendMode.DstOut)
    }
}

/** The app icon drawn natively, for brand moments. */
@Composable
fun VarcoAppIcon(size: Dp, modifier: Modifier = Modifier) {
    val shape = RoundedCornerShape(size * 0.2237f)
    // A faint outline keeps the ink icon visible on the dark background.
    Box(modifier.size(size).clip(shape).background(Varco.Night).border(0.5.dp, Color.White.copy(alpha = 0.12f), shape),
        Alignment.Center) {
        VarcoMark(size, Varco.Mint)
    }
}

data class PathStep(val icon: ImageVector, val title: String, val detail: String)

/** The encrypted path of a recognition as a vertical timeline, as on iOS. */
@Composable
fun VarcoPath(
    steps: List<PathStep>,
    current: Int? = null,
    durations: Map<Int, Long> = emptyMap(),
    tint: Color = Varco.Mint,
    onTint: Color = Varco.Night,
    secondary: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    /** Titles of the current and completed steps; white on the dark processing panel in both themes. */
    primary: Color = MaterialTheme.colorScheme.onSurface,
    showDetails: Boolean = true,
) {
    val pulse = rememberInfiniteTransition(label = "pulse")
        .animateFloat(1f, 0.45f, infiniteRepeatable(tween(700), RepeatMode.Reverse), label = "alpha")
    Column {
        steps.forEachIndexed { index, step ->
            val done = current != null && index < current
            val pending = current != null && index > current
            Row(Modifier.height(IntrinsicSize.Min)) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Box(
                        Modifier.size(36.dp).clip(CircleShape)
                            .background(if (pending) secondary.copy(alpha = 0.18f) else tint)
                            .alpha(if (index == current) pulse.value else 1f),
                        Alignment.Center,
                    ) {
                        Icon(if (done) Icons.Rounded.Check else step.icon, null, Modifier.size(18.dp),
                            tint = if (pending) secondary else onTint)
                    }
                    if (index != steps.lastIndex) {
                        Box(Modifier.width(2.dp).weight(1f).heightIn(min = 18.dp)
                            .background(if (done) tint else secondary.copy(alpha = 0.35f)))
                    }
                }
                Column(Modifier.padding(start = 16.dp, top = 7.dp, bottom = if (index == steps.lastIndex) 0.dp else 20.dp).fillMaxWidth()) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(step.title, style = MaterialTheme.typography.titleMedium,
                            color = if (pending) secondary else primary, modifier = Modifier.weight(1f))
                        durations[index]?.let {
                            Text(String.format(Locale.ITALY, "%.1f s", it / 1000.0),
                                style = MaterialTheme.typography.bodyMedium, color = secondary)
                        }
                    }
                    if (showDetails) Text(step.detail, style = MaterialTheme.typography.bodyMedium, color = secondary)
                }
            }
        }
    }
}

val recognitionSteps = listOf(
    PathStep(Icons.Rounded.Smartphone, "Sul dispositivo", "Il volto diventa una rappresentazione numerica."),
    PathStep(Icons.Rounded.Lock, "Cifratura", "La richiesta viene cifrata con la tua chiave."),
    PathStep(Icons.Rounded.Dns, "Sul server", "Il confronto avviene senza decifrare."),
    PathStep(Icons.Rounded.VerifiedUser, "Esito", "Solo questo dispositivo può leggerlo."),
)

/** Device silhouette from the name, matching the iOS app and the web demo. */
/** Compiled once: the device list draws an icon per row on every recomposition. */
private val nonWordCharacters = Regex("[^\\p{L}\\p{N}]+")

fun deviceIcon(name: String): ImageVector {
    val words = name.lowercase(Locale.ROOT).split(nonWordCharacters).toSet()
    return when {
        "ipad" in words || "tablet" in words || "galaxy tab" in name.lowercase(Locale.ROOT) -> Icons.Rounded.TabletMac
        "iphone" in words -> Icons.Rounded.PhoneIphone
        words.any { it in setOf("mac", "macbook", "laptop", "computer", "pc") } -> Icons.Rounded.Laptop
        else -> Icons.Rounded.PhoneAndroid
    }
}

/**
 * Gallery avatar: bundled public portrait, local thumbnail of a face enrolled here, or initials.
 * The image is read and checked off the main thread; the initials show meanwhile.
 */
@Composable
fun IdentityAvatar(identity: RoomIdentity, presetId: String?, roomId: String?, size: Dp, local: LocalPortraitStore) {
    val context = LocalContext.current
    val bitmap by produceState(PortraitLibrary.cached(identity, presetId), identity.identityId, presetId, roomId) {
        if (value == null) value = withContext(Dispatchers.IO) {
            PortraitLibrary.image(context, identity, presetId) ?: roomId?.let { local.load(identity.identityId, it) }
        }
    }
    val shape = RoundedCornerShape(size * 0.28f)
    val image = bitmap
    if (image != null) {
        Image(image.asImageBitmap(), null, Modifier.size(size).clip(shape).clearAndSetSemantics { }, contentScale = ContentScale.Crop)
    } else {
        val words = identity.name.split(Regex("\\s+")).filter { it.isNotEmpty() }
        val initials = (if (words.size > 1) listOf(words.first(), words.last()) else words.take(1))
            .mapNotNull { it.firstOrNull()?.uppercaseChar() }.joinToString("")
        // Sized to the avatar, not the font scale, so large text never spills out of it.
        val fontSize = with(LocalDensity.current) { (size * 0.34f).toSp() }
        // Decoration: the row around it reads the name.
        Box(Modifier.size(size).clip(shape).background(MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)).clearAndSetSemantics { },
            Alignment.Center) {
            Text(initials.ifEmpty { "?" }, color = MaterialTheme.colorScheme.primary, maxLines = 1,
                fontWeight = FontWeight.SemiBold, fontSize = fontSize)
        }
    }
}

/**
 * The iOS public portrait bundle, packaged as assets. The index hash, each JPEG hash, the name and
 * the position within the preset are checked, as on iOS; no photo is chosen by similarity.
 */
object PortraitLibrary {
    private const val INDEX_SHA256 = "751a16f74053cdc2972b64bd8d170f0cbb9ce701dadf1f981013340ae095ab37"
    private val presetSizes = mapOf("public-12" to 12, "public-32" to 32, "public-64" to 64, "public-120" to 120, "public-128" to 128)
    private data class Entry(val name: String, val position: Int, val file: String, val sha256: String)
    @Volatile private var entries: Map<String, Entry>? = null
    private val cache = LruCache<String, Bitmap>(64)

    /** A portrait already decoded, without touching storage. */
    fun cached(identity: RoomIdentity, presetId: String?): Bitmap? {
        val size = presetSizes[presetId] ?: return null
        val entry = entries?.get(identity.identityId) ?: return null
        return if (entry.name == identity.name && entry.position <= size) cache.get(entry.file) else null
    }

    fun image(context: Context, identity: RoomIdentity, presetId: String?): Bitmap? {
        val size = presetSizes[presetId] ?: return null
        val entry = index(context)[identity.identityId] ?: return null
        if (entry.name != identity.name || entry.position > size) return null
        cache.get(entry.file)?.let { return it }
        val bytes = runCatching { context.assets.open("Portraits/${entry.file}").use { it.readBytes() } }.getOrNull() ?: return null
        if (bytes.size > 256 * 1024 || sha256(bytes) != entry.sha256) return null
        val options = BitmapFactory.Options().apply { inSampleSize = 2 }
        return BitmapFactory.decodeByteArray(bytes, 0, bytes.size, options)?.also { cache.put(entry.file, it) }
    }

    private fun index(context: Context): Map<String, Entry> = entries ?: synchronized(this) {
        entries ?: runCatching {
            val bytes = context.assets.open("Portraits/index.json").use { it.readBytes() }
            check(bytes.size <= 256 * 1024 && sha256(bytes) == INDEX_SHA256)
            val json = JSONObject(String(bytes))
            check(json.getString("schema") == "varco-portrait-bundle" && json.getInt("version") == 1)
            val list = json.getJSONArray("entries")
            (0 until list.length()).associate { i ->
                val e = list.getJSONObject(i)
                e.getString("identity_id") to Entry(e.getString("name"), e.getInt("position"),
                    e.getString("filename"), e.getString("photo_sha256"))
            }
        }.getOrDefault(emptyMap()).also { entries = it }
    }

    private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}

@Composable
fun PageDots(count: Int, page: Int) {
    Row(Modifier.clearAndSetSemantics { contentDescription = "Pagina ${page + 1} di $count" },
        horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        repeat(count) { index ->
            Box(Modifier.height(8.dp).width(if (index == page) 22.dp else 8.dp).clip(CircleShape)
                .background(if (index == page) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant))
        }
    }
}

@Composable
fun VSpace(height: Dp) = Spacer(Modifier.height(height))

/** The host of a server address, or the address itself when it does not parse; never throws. */
fun hostOf(address: String): String = android.net.Uri.parse(address.trim()).host?.takeIf { it.isNotEmpty() } ?: address.trim()

/** A tappable row announced with its action, e.g. «Doppio tocco per aprire». */
fun Modifier.clickableRow(label: String, enabled: Boolean = true, onClick: () -> Unit) =
    clickable(enabled = enabled, onClickLabel = label, role = Role.Button, onClick = onClick)

/** Copies text and confirms with a short message (Android 13+ shows its own confirmation). */
@Composable
fun rememberCopy(): (String, String) -> Unit {
    val context = LocalContext.current
    return remember(context) {
        { text, confirmation ->
            val clipboard = context.getSystemService(android.content.ClipboardManager::class.java)
            clipboard?.setPrimaryClip(android.content.ClipData.newPlainText("Varco", text))
            if (android.os.Build.VERSION.SDK_INT < 33) {
                android.widget.Toast.makeText(context, confirmation, android.widget.Toast.LENGTH_SHORT).show()
            }
        }
    }
}

/** List row on the Material 3 1.5 overload, where the headline is the trailing content lambda. */
@Composable
fun ListRow(
    headlineContent: @Composable () -> Unit,
    modifier: Modifier = Modifier,
    supportingContent: (@Composable () -> Unit)? = null,
    leadingContent: (@Composable () -> Unit)? = null,
    trailingContent: (@Composable () -> Unit)? = null,
    /** The row of what is open beside the list. */
    selected: Boolean = false,
) = androidx.compose.material3.ListItem(
    modifier = if (selected) modifier.semantics { this.selected = true }
        .background(MaterialTheme.colorScheme.secondaryContainer) else modifier,
    supportingContent = supportingContent,
    leadingContent = leadingContent,
    trailingContent = trailingContent,
    colors = if (selected) androidx.compose.material3.ListItemDefaults.colors(containerColor = MaterialTheme.colorScheme.secondaryContainer)
        // Transparent: rows take the colour of what holds them (a sheet, a rounded box).
        else androidx.compose.material3.ListItemDefaults.colors(containerColor = androidx.compose.ui.graphics.Color.Transparent),
    content = headlineContent,
)

/** False while an overlay fades out: Back then belongs to what is in front, not to it. */
val LocalOverlayActive = androidx.compose.runtime.compositionLocalOf { true }

/** Back for a screen shown as an overlay; inactive during its exit animation. */
@Composable
fun OverlayBackHandler(enabled: Boolean = true, onBack: () -> Unit) =
    androidx.activity.compose.BackHandler(enabled && LocalOverlayActive.current, onBack)

/** Material (Tooltips): an icon-only button says what it does on long press, hover or focus. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun Tooltip(text: String, content: @Composable () -> Unit) = TooltipBox(
    positionProvider = TooltipDefaults.rememberTooltipPositionProvider(TooltipAnchorPosition.Below),
    tooltip = { PlainTooltip { Text(text) } },
    state = rememberTooltipState(),
    content = content,
)

/** A window under 480 dp tall, such as a phone in landscape: small bars, so the content keeps the height. */
@Composable
internal fun compactHeight(): Boolean =
    !currentWindowAdaptiveInfo().windowSizeClass.isHeightAtLeastBreakpoint(WindowSizeClass.HEIGHT_DP_MEDIUM_LOWER_BOUND)

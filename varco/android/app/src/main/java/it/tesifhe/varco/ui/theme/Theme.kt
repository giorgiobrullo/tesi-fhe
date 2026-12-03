package it.tesifhe.varco.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.MaterialExpressiveTheme
import androidx.compose.material3.MotionScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

/** The app icon: a mint door on ink. Same values as the iOS `VarcoTheme`. */
object Varco {
    val Mint = Color(0xFF8FE598)
    val Night = Color(0xFF0C1411)
    val InkGreen = Color(0xFF176645)
    /** Camera guide states, always drawn on dimmed video. */
    val GuideCorrection = Color(0xFFFFC74D)
}

// Neutral surfaces carry a slight green tint, so the brand reads without colouring content.
private val Light = lightColorScheme(
    primary = Varco.InkGreen,
    onPrimary = Color.White,
    primaryContainer = Varco.Mint,
    onPrimaryContainer = Varco.Night,
    secondary = Color(0xFF4E6354),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFD0E8D4),
    onSecondaryContainer = Color(0xFF0B1F12),
    tertiary = Color(0xFF3B6470),
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFBFE9F7),
    onTertiaryContainer = Color(0xFF001F27),
    background = Color(0xFFF7FBF5),
    onBackground = Color(0xFF171D18),
    surface = Color(0xFFF7FBF5),
    onSurface = Color(0xFF171D18),
    surfaceVariant = Color(0xFFDCE5DA),
    onSurfaceVariant = Color(0xFF414941),
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = Color(0xFFF1F5EF),
    surfaceContainer = Color(0xFFEBF0E9),
    surfaceContainerHigh = Color(0xFFE5EAE3),
    surfaceContainerHighest = Color(0xFFE0E4DE),
    outline = Color(0xFF717970),
    outlineVariant = Color(0xFFC0C9BE),
    error = Color(0xFFBA1A1A),
    onError = Color.White,
    errorContainer = Color(0xFFFFDAD6),
    onErrorContainer = Color(0xFF410002),
    inverseSurface = Color(0xFF2C322D),
    inverseOnSurface = Color(0xFFEEF2EC),
    inversePrimary = Varco.Mint,
    surfaceBright = Color(0xFFF7FBF5),
    surfaceDim = Color(0xFFD7DBD5),
    surfaceTint = Varco.InkGreen,
    scrim = Color.Black,
)

private val Dark = darkColorScheme(
    primary = Varco.Mint,
    onPrimary = Varco.Night,
    // Darker than primary, so containers keep their tonal emphasis below it.
    primaryContainer = Color(0xFF1F5232),
    onPrimaryContainer = Color(0xFFB6F2BC),
    secondary = Color(0xFFB4CCB8),
    onSecondary = Color(0xFF203527),
    secondaryContainer = Color(0xFF364B3C),
    onSecondaryContainer = Color(0xFFD0E8D4),
    tertiary = Color(0xFFA3CDDB),
    onTertiary = Color(0xFF033641),
    tertiaryContainer = Color(0xFF214C57),
    onTertiaryContainer = Color(0xFFBFE9F7),
    background = Varco.Night,
    onBackground = Color(0xFFDEE4DC),
    surface = Varco.Night,
    onSurface = Color(0xFFDEE4DC),
    surfaceVariant = Color(0xFF414941),
    onSurfaceVariant = Color(0xFFC0C9BE),
    surfaceContainerLowest = Color(0xFF080E0B),
    surfaceContainerLow = Color(0xFF151C18),
    surfaceContainer = Color(0xFF19201C),
    surfaceContainerHigh = Color(0xFF232B26),
    surfaceContainerHighest = Color(0xFF2E3631),
    outline = Color(0xFF8A9389),
    outlineVariant = Color(0xFF414941),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005),
    errorContainer = Color(0xFF93000A),
    onErrorContainer = Color(0xFFFFDAD6),
    inverseSurface = Color(0xFFDEE4DC),
    inverseOnSurface = Color(0xFF2C322D),
    inversePrimary = Varco.InkGreen,
    surfaceBright = Color(0xFF353B37),
    surfaceDim = Varco.Night,
    surfaceTint = Varco.Mint,
    scrim = Color.Black,
)

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun VarcoTheme(content: @Composable () -> Unit) {
    MaterialExpressiveTheme(
        colorScheme = if (isSystemInDarkTheme()) Dark else Light,
        motionScheme = MotionScheme.expressive(),
        content = content,
    )
}

/** Primary actions: mint fill with an ink label in both appearances, like iOS. */
@Composable
fun brandButtonColors() = ButtonDefaults.buttonColors(
    containerColor = Varco.Mint,
    contentColor = Varco.Night,
)

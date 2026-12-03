package it.tesifhe.varco

import android.app.Application
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.ProcessLifecycleOwner
import it.tesifhe.varco.ui.VarcoModel

/** Holds the app's model for the life of the process, as the iOS app holds `AccessModel`. */
class VarcoApplication : Application() {
    val model: VarcoModel by lazy { VarcoModel(this) }

    override fun onCreate() {
        super.onCreate()
        ProcessLifecycleOwner.get().lifecycle.addObserver(LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_START -> model.onForeground()
                Lifecycle.Event.ON_STOP -> model.onBackground()
                else -> Unit
            }
        })
    }
}

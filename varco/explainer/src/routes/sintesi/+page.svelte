<script lang="ts">
	import Problema from '#lib/sections/Problema.svelte';
	import Embedding from '#lib/sections/Embedding.svelte';
	import Decisione from '#lib/sections/Decisione.svelte';
	import Interi from '#lib/sections/Interi.svelte';
	import Cifrare from '#lib/sections/Cifrare.svelte';
	import Somme from '#lib/sections/Somme.svelte';
	import Polinomi from '#lib/sections/Polinomi.svelte';
	import Ruota from '#lib/sections/Ruota.svelte';
	import Cifre from '#lib/sections/Cifre.svelte';
	import Torneo from '#lib/sections/Torneo.svelte';
	import Risposta from '#lib/sections/Risposta.svelte';
	import { resolve } from '$app/paths';
	import type { Component } from 'svelte';

	type Stage = { name: string; comp: Component<{ step: number }>; frames: { step: number; text: string }[] };
	const stages: Stage[] = [
		{ name: 'Problema', comp: Problema, frames: [
			{ step: 1, text: 'Inviare la foto al server significa fargliela vedere.' },
			{ step: 3, text: 'Il telefono invia un cifrato: il server calcola senza vedere, e la risposta torna cifrata.' } ] },
		{ name: 'Volto', comp: Embedding, frames: [
			{ step: 1, text: 'Ogni foto diventa un vettore di 512 numeri, riportato a lunghezza uno.' },
			{ step: 2, text: 'Foto della stessa persona puntano nella stessa direzione: distanza piccola.' } ] },
		{ name: 'Decisione', comp: Decisione, frames: [
			{ step: 2, text: 'Si sceglie il candidato con lo score più basso e lo si accetta se rispetta la soglia.' },
			{ step: 3, text: 'Altrimenti la risposta è 0. Il server restituisce solo un\'identità o 0.' } ] },
		{ name: 'Interi', comp: Interi, frames: [
			{ step: 2, text: 'Le coordinate vengono arrotondate a poche tacche; i valori fuori scala si fermano al bordo.' },
			{ step: 3, text: 'Nel progetto sette valori, da −3 a 3: il riconoscimento resta quasi identico.' } ] },
		{ name: 'Cifratura', comp: Cifrare, frames: [
			{ step: 2, text: 'Messaggio, più un piccolo errore, più un numero della chiave: il server vede solo il totale.' },
			{ step: 3, text: 'Chi ha la chiave toglie il suo numero e arrotonda al posto più vicino.' } ] },
		{ name: 'Rumore', comp: Somme, frames: [
			{ step: 0, text: 'Somme e prodotti per numeri noti funzionano sui cifrati: così si calcolano gli score.' },
			{ step: 2, text: 'Ma il rumore cresce, e le somme non bastano per confrontare.' } ] },
		{ name: 'Polinomi', comp: Polinomi, frames: [
			{ step: 1, text: 'Un polinomio è una lista; moltiplicare per X la fa girare.' },
			{ step: 2, text: 'Un solo prodotto di liste dà il prodotto scalare, cioè lo score.' } ] },
		{ name: 'Bootstrapping', comp: Ruota, frames: [
			{ step: 2, text: 'La tabella sta su una ruota; i CMux la girano di quanto dice il cifrato, alla cieca.' },
			{ step: 3, text: 'Si legge un cifrato nuovo e pulito: l\'errore ha scelto solo la casella.' },
			{ step: 4, text: 'Se il rumore esce dal blocco, il risultato è pulito ma sbagliato.' } ] },
		{ name: 'Cifre', comp: Cifre, frames: [
			{ step: 3, text: 'Gli score si spezzano in tre cifre e si confrontano come a mano: decide la prima diversa.' } ] },
		{ name: 'Torneo', comp: Torneo, frames: [
			{ step: 1, text: 'Sfide a coppie in parallelo: con 128 iscritti bastano sette livelli.' },
			{ step: 3, text: 'Il vincitore porta identità e soglia; l\'ultimo confronto decide fra identità e 0.' } ] },
		{ name: 'Risposta', comp: Risposta, frames: [
			{ step: 0, text: 'Solo il telefono apre la risposta.' },
			{ step: 1, text: 'Circa 1,9 s su un Apple M4 Max con 120 iscritti, contro 21 µs in chiaro.' },
			{ step: 2, text: 'Il server non ha visto nulla: né foto, né score, né esito.' } ] }
	];
	const flat = stages.flatMap((s, si) => s.frames.map((f, fi) => ({ si, fi })));
	let pos = $state(0);
	const cur = $derived(flat[pos]);
	const stage = $derived(stages[cur.si]);
	const frame = $derived(stage.frames[cur.fi]);
	let root: HTMLElement | undefined = $state();

	const go = (d: number) => (pos = Math.max(0, Math.min(flat.length - 1, pos + d)));
	const jump = (si: number) => (pos = flat.findIndex((f) => f.si === si));
	function key(e: KeyboardEvent) {
		if (['ArrowRight', 'PageDown', ' ', 'Enter'].includes(e.key)) { e.preventDefault(); go(1); }
		else if (['ArrowLeft', 'PageUp', 'Backspace'].includes(e.key)) { e.preventDefault(); go(-1); }
		else if (e.key === 'Home') pos = 0;
		else if (e.key === 'End') pos = flat.length - 1;
		else if (e.key === 'f' || e.key === 'F') toggleFull();
	}
	function toggleFull() {
		if (document.fullscreenElement) document.exitFullscreen?.().catch(() => {});
		else root?.requestFullscreen?.().catch(() => {});
	}
</script>

<svelte:head><title>Varco · Sintesi</title></svelte:head>
<svelte:window onkeydown={key} />

<div class="screen" bind:this={root}>
	<header>
		<a class="brand" href={resolve('/')}>
			<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 21h16M6 21V4l9-2v19M15 5h3v16M11 12v1" /></svg>
			<span>Varco</span>
		</a>
		<span class="count mono">{pos + 1} / {flat.length}</span>
		<button type="button" class="ghost" onclick={toggleFull}>Schermo intero</button>
	</header>

	<main>
		<div class="graphic">
			{#key cur.si}
				{@const C = stage.comp}
				<C step={frame.step} />
			{/key}
		</div>
		<div class="side">
			<p class="stage">{cur.si + 1} · {stage.name}</p>
			<p class="line" aria-live="polite">{frame.text}</p>
			<div class="nav">
				<button type="button" onclick={() => go(-1)} disabled={pos === 0} aria-label="Indietro">←</button>
				<button type="button" class="primary" onclick={() => go(1)} disabled={pos === flat.length - 1} aria-label="Avanti">→</button>
			</div>
			<p class="hint">Frecce o spazio per avanzare, F per lo schermo intero.</p>
		</div>
	</main>

	<nav class="pipeline" aria-label="Fasi">
		{#each stages as s, i (s.name)}
			<button type="button" class:on={i === cur.si} class:done={i < cur.si} onclick={() => jump(i)}>
				<span class="dot"></span><span class="lbl">{s.name}</span>
			</button>
		{/each}
	</nav>
</div>

<style>
	.screen{height:100dvh;display:grid;grid-template-rows:auto 1fr auto;background:var(--background);padding:0 max(24px,env(safe-area-inset-right)) 0 max(24px,env(safe-area-inset-left))}
	header{display:flex;align-items:center;gap:16px;height:64px}
	.brand{display:flex;align-items:center;gap:10px;font-size:20px;font-weight:650;letter-spacing:-.5px;color:var(--text);text-decoration:none;margin-right:auto}
	.brand svg{width:23px;height:23px;stroke:currentColor;stroke-width:1.65;fill:none;stroke-linecap:round;stroke-linejoin:round}
	.count{color:var(--secondary);font-size:13px}
	.ghost{background:var(--subtle);border:0;border-radius:10px;padding:8px 12px;color:var(--accent);font-size:14px;font-weight:550}
	main{display:grid;grid-template-columns:minmax(0,1.7fr) minmax(260px,1fr);gap:40px;align-items:center;min-height:0;padding:8px 0}
	.graphic{height:100%;min-height:0;background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:24px;display:grid;place-items:center;overflow:hidden}
	.graphic :global(svg){width:100%;height:100%;max-height:100%}
	.side{display:grid;gap:18px;align-content:center}
	.stage{color:var(--secondary);font-size:15px}
	.line{font-size:clamp(22px,2.4vw,32px);line-height:1.3;letter-spacing:-.5px;font-weight:600;text-wrap:balance}
	.nav{display:flex;gap:10px}
	.nav button{width:52px;height:52px;border-radius:26px;border:0;background:var(--subtle);color:var(--text);font-size:20px}
	.nav button.primary{background:var(--accent);color:#fff}
	.nav button:disabled{opacity:.35;cursor:default}
	.hint{font-size:12px;color:var(--secondary)}
	.pipeline{display:flex;gap:4px;padding:14px 0 18px;overflow-x:auto}
	.pipeline button{flex:1;min-width:84px;display:grid;justify-items:center;gap:6px;background:none;border:0;padding:6px 2px;color:var(--secondary);font-size:12px}
	.pipeline .dot{width:100%;height:4px;border-radius:2px;background:var(--line);transition:background .3s}
	.pipeline button.done .dot{background:color-mix(in srgb,var(--accent) 45%,var(--line))}
	.pipeline button.on .dot{background:var(--accent)}
	.pipeline button.on{color:var(--text);font-weight:600}
	@media (max-width:860px){
		main{grid-template-columns:minmax(0,1fr);gap:14px;align-content:start}
		.graphic{height:52dvh}
		.line{font-size:20px}
		.hint{display:none}
	}
	@media (prefers-reduced-motion:reduce){.pipeline .dot{transition:none}}
</style>

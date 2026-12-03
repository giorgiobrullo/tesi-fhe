<script lang="ts" module>
	export type Faq = { q: string; a: string };
	export type Align = 'r' | 'l' | 't' | 'b' | 'tr' | 'tl' | 'br' | 'bl' | 'c';
	// to: optional point of the graphic (viewBox units) that the paragraph talks about
	export type Step = { text: string; at?: [number, number]; align?: Align; to?: [number, number]; faq?: Faq[]; w?: number };
</script>

<script lang="ts">
	import type { Snippet } from 'svelte';

	let {
		id,
		title,
		deck = '',
		steps,
		graphic,
		interactive = false
	}: { id: string; title: string; deck?: string; steps: Step[]; graphic: Snippet<[number]>; interactive?: boolean; vb?: string } = $props();

	let active = $state(0);
	let nodes: HTMLElement[] = $state([]);
	let viz: HTMLElement | undefined = $state();
	let map = $state({ s: 1, ox: 0, oy: 0, vx: 0, vy: 0, ok: false });
	let intro: HTMLElement | undefined = $state();
	let seen = $state(false);
	let stepsEl: HTMLElement | undefined = $state();
	let shown = $state(false);
	$effect(() => {
		if (!stepsEl) return;
		const io = new IntersectionObserver(([e]) => (shown = e.isIntersecting), { rootMargin: '-30% 0px -30% 0px' });
		io.observe(stepsEl);
		return () => io.disconnect();
	});

	$effect(() => {
		const io = new IntersectionObserver(
			(es) => {
				for (const e of es) if (e.isIntersecting) active = Number((e.target as HTMLElement).dataset.i);
			},
			{ rootMargin: '-48% 0px -48% 0px' }
		);
		for (const n of nodes) if (n) io.observe(n);
		return () => io.disconnect();
	});
	$effect(() => {
		if (!intro) return;
		const io = new IntersectionObserver(([e]) => { if (e.isIntersecting) seen = true; }, { threshold: 0.4 });
		io.observe(intro);
		return () => io.disconnect();
	});
	function measure() {
		const svg = viz?.querySelector('svg');
		if (!svg || !viz) return;
		const box = svg.viewBox.baseVal;
		const r = svg.getBoundingClientRect(), v = viz.getBoundingClientRect();
		// cap the magnification so graphics with a small viewBox do not get oversized type
		const MAXS = 1.45;
		const natural = Math.min(r.width / box.width, r.height / box.height);
		if (natural > MAXS + 0.01) {
			svg.style.maxWidth = box.width * MAXS + 'px';
			svg.style.maxHeight = box.height * MAXS + 'px';
			return requestAnimationFrame(measure);
		}
		const s = natural;
		map = { s, ox: r.left - v.left + (r.width - box.width * s) / 2, oy: r.top - v.top + (r.height - box.height * s) / 2, vx: box.x, vy: box.y, ok: true };
	}
	$effect(() => {
		if (!viz) return;
		measure();
		const ro = new ResizeObserver(measure);
		ro.observe(viz);
		return () => ro.disconnect();
	});
	const px = (p: [number, number]) => [map.ox + (p[0] - map.vx) * map.s, map.oy + (p[1] - map.vy) * map.s];
	const target = $derived(steps[active]?.to);
</script>

<section class="chapter" {id} aria-labelledby="{id}-t">
	<header class="intro" class:seen bind:this={intro}>
		<h2 id="{id}-t">{title}</h2>
		{#if deck}<p class="deck">{deck}</p>{/if}
	</header>
	<div class="body">
		<div class="steps" bind:this={stepsEl}>
			{#each steps as s, i (i)}
				<div class="step" class:on={i === active} data-i={i} data-step bind:this={nodes[i]}>
					<div class="txt">
						<p>{@html s.text}</p>
						{#if s.faq}
							{#each s.faq as f (f.q)}
								<details><summary>{f.q}</summary><p>{@html f.a}</p></details>
							{/each}
						{/if}
					</div>
				</div>
			{/each}
		</div>
		<div class="stage" class:interactive class:shown>
			<div class="viz" bind:this={viz}>
				{@render graphic(active)}
				{#if map.ok && target}
					{#key active}
						{@const t = px(target)}
						<span class="pulse" style="left:{t[0]}px;top:{t[1]}px" aria-hidden="true"></span>
					{/key}
				{/if}
			</div>
		</div>
	</div>
</section>

<style>
	.chapter{position:relative}
	.intro{max-width:780px;margin:0 auto;padding:0 32px;min-height:calc(100vh - 64px);display:grid;place-content:center;text-align:center}
	.intro h2,.intro .deck{opacity:0;transform:translateY(24px);transition:opacity .9s ease,transform 1s cubic-bezier(.2,.7,.2,1)}
	.intro .deck{transition-delay:.15s}
	.intro.seen h2,.intro.seen .deck{opacity:1;transform:none}
	@media (prefers-reduced-motion:reduce){.stage{transition:none}}
	h2{font-size:clamp(36px,5.2vw,62px);letter-spacing:-1.8px;line-height:1.04;font-weight:700}
	.deck{font-size:clamp(18px,1.9vw,22px);line-height:1.55;color:var(--secondary);margin-top:20px;text-wrap:pretty}
	.body{display:grid;grid-template-columns:minmax(300px,0.72fr) minmax(0,1.6fr);gap:3vw;max-width:1500px;margin:0 auto;padding:0 3vw}
	.steps{padding:30vh 0 40vh}
	.step{min-height:62vh;display:flex;flex-direction:column;justify-content:center}
	.txt{padding-left:20px;border-left:3px solid var(--line);transition:border-color .4s ease}
	.step.on .txt{border-left-color:var(--accent)}
	.txt > p{font-size:18.5px;line-height:1.65;color:var(--secondary);transition:color .4s ease;text-wrap:pretty}
	.step.on .txt > p{color:var(--text)}
	.step :global(b){font-weight:650;color:var(--text)}
	.step :global(.m){font-family:var(--mono);font-size:.86em;background:var(--subtle);padding:1px 5px;border-radius:5px;white-space:nowrap}
	.step :global(var){font-family:var(--serif);font-style:italic;font-size:1.06em}
	details{margin-top:14px;border-top:1px solid var(--line);padding-top:10px}
	summary{cursor:pointer;font-size:15px;font-weight:600;color:var(--accent);list-style:none;display:flex;gap:8px;align-items:baseline}
	summary::before{content:'+';font-family:var(--mono);transition:transform .2s}
	details[open] summary::before{transform:rotate(45deg)}
	summary::-webkit-details-marker{display:none}
	details p{font-size:16px;line-height:1.6;color:var(--secondary);margin-top:6px}
	.stage{position:sticky;top:64px;height:calc(100vh - 64px);height:calc(100dvh - 64px);display:grid;place-items:start center;pointer-events:none;opacity:0;transition:opacity .45s ease}
	.stage.shown{opacity:1}
	.stage.interactive{pointer-events:auto}
	.viz{position:relative;width:100%;height:calc(100% - 120px);margin-top:20px;display:grid;place-items:center}
	.viz > :global(svg:first-child){width:100%;height:100%}
	.pulse{position:absolute;width:16px;height:16px;margin:-8px 0 0 -8px;border-radius:50%;background:var(--panel);border:2.5px solid var(--accent);box-sizing:border-box;box-shadow:0 0 0 0 color-mix(in srgb,var(--accent) 50%,transparent);animation:pulse 1.6s ease-out 3 .2s;pointer-events:none}
	@keyframes pulse{0%{box-shadow:0 0 0 0 color-mix(in srgb,var(--accent) 55%,transparent)}100%{box-shadow:0 0 0 18px transparent}}
	@media (max-width:979px){
		.intro{padding:16vh 20px 6vh}
		.body{grid-template-columns:minmax(0,1fr);padding:0}
		.stage{order:-1;top:56px;height:50vh;height:50dvh;z-index:2;background:var(--background);opacity:1}
		.viz{height:100%}
		.steps{padding:6vh 16px 30vh}
		.step{min-height:60vh;justify-content:flex-start;padding:4vh 0 0}
		.txt,.step.on .txt{border-left:0;padding:16px 18px;background:var(--panel);border:1px solid var(--line);border-radius:14px}
		.txt > p{font-size:17px}
		}
	@media (prefers-reduced-motion:reduce){.intro h2,.intro .deck{opacity:1;transform:none;transition:none}.pulse{animation:none}.txt,.txt > p{transition:none}}
</style>

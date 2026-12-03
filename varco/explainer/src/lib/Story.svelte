<script lang="ts">
	import type { Snippet } from 'svelte';

	type Step = { text: string };
	let {
		id,
		title,
		steps,
		graphic
	}: { id: string; title: string; steps: Step[]; graphic: Snippet<[number]> } = $props();

	let active = $state(0);
	let nodes: HTMLElement[] = $state([]);

	$effect(() => {
		const io = new IntersectionObserver(
			(entries) => {
				for (const e of entries) {
					if (e.isIntersecting) active = Number((e.target as HTMLElement).dataset.i);
				}
			},
			{ rootMargin: '-45% 0px -45% 0px' }
		);
		for (const n of nodes) if (n) io.observe(n);
		return () => io.disconnect();
	});
</script>

<section class="story" {id} aria-labelledby="{id}-title">
	<div class="head">
		<h2 id="{id}-title">{title}</h2>
	</div>
	<div class="body">
		<div class="graphic" aria-hidden="true">
			<div class="frame">{@render graphic(active)}</div>
			<div class="dots">
				{#each steps as _, i (i)}<span class:on={i === active}></span>{/each}
			</div>
		</div>
		<div class="steps">
			{#each steps as s, i (i)}
				<div class="step" class:on={i === active} data-i={i} bind:this={nodes[i]}>
					<p>{@html s.text}</p>
				</div>
			{/each}
		</div>
	</div>
</section>

<style>
	.story{max-width:1180px;margin:0 auto;padding:72px 32px 24px}
	.head{max-width:720px;margin-bottom:8px}
	h2{font-size:clamp(28px,4vw,40px);letter-spacing:-1px;line-height:1.1;font-weight:700}
	.body{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.15fr);gap:48px;align-items:start}
	.graphic{position:sticky;top:96px;height:calc(100vh - 140px);max-height:640px;display:flex;flex-direction:column;justify-content:center;gap:14px;order:2}
	.frame{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:20px;flex:1;min-height:0;display:grid;place-items:center;overflow:hidden}
	.frame :global(svg){width:100%;height:100%;max-height:100%}
	.dots{display:flex;gap:6px;justify-content:center}
	.dots span{width:6px;height:6px;border-radius:50%;background:var(--line);transition:background .3s,transform .3s}
	.dots span.on{background:var(--accent);transform:scale(1.3)}
	.steps{order:1;padding:20vh 0 30vh}
	.step{min-height:62vh;display:flex;align-items:center}
	.step p{font-size:19px;line-height:1.6;max-width:30em;color:var(--secondary);transition:color .35s}
	.step.on p{color:var(--text)}
	.step :global(b){font-weight:600;color:var(--text)}
	.step :global(.m){font-family:var(--mono);font-size:.92em}
	@media (max-width:860px){
		.story{padding:56px 20px 8px}
		.body{grid-template-columns:minmax(0,1fr);gap:0}
		.graphic{order:0;top:64px;height:46vh;z-index:2;background:var(--background);padding-bottom:10px}
		.frame{padding:12px}
		.steps{padding:4vh 0 20vh}
		.step{min-height:56vh;align-items:flex-start;padding-top:4vh}
		.step p{font-size:17px;background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px 18px}
	}
	@media (prefers-reduced-motion:reduce){.dots span,.step p{transition:none}}
</style>

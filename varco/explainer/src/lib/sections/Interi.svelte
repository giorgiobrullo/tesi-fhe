<script lang="ts">
	import { fade } from 'svelte/transition';
	let { step }: { step: number } = $props();
	// Example of the thesis: delta = 0.25, B = 2. Project: B = 3.
	const B = $derived(step >= 3 ? 3 : 2);
	const X0 = 270, PX = 62;
	const tickX = (k: number) => X0 + k * PX;
	const ticks = $derived(Array.from({ length: 2 * B + 1 }, (_, i) => i - B));
</script>

<svg viewBox="0 0 540 320">
	<rect x={tickX(-B) - PX / 2} y="120" width={(2 * B + 1) * PX} height="56" rx="8" fill="var(--subtle)" class="anim" />
	{#each ticks as k (k)}
		<g class="a-appear" style="--d:{Math.abs(k) * 80}ms">
			<line x1={tickX(k)} y1="120" x2={tickX(k)} y2="176" stroke="var(--line)" />
			<text x={tickX(k)} y="200" text-anchor="middle" font-size="15" class="mono" fill="var(--text)">{k < 0 ? '−' + -k : k}</text>
			{#if step < 3}<text x={tickX(k)} y="220" text-anchor="middle" font-size="12" class="mono" fill="var(--secondary)">{(k * 0.25).toFixed(2).replace('.', ',').replace('-', '−')}</text>{/if}
		</g>
	{/each}
	<text x={X0} y="250" text-anchor="middle" font-size="14" fill="var(--secondary)">{step >= 3 ? 'nel progetto: sette valori, da −3 a 3' : 'sotto ogni tacca, il valore che rappresenta'}</text>
	{#if step >= 1 && step < 3}
	<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
		<!-- 0.6 = 2.4 ticks -> 2 -->
		<g class="anim">
			<circle cx={tickX(1.2)} cy="80" r="7" fill="var(--accent)" class="a-drop" />
			<text x={tickX(1.2) - 12} y="84" text-anchor="end" font-size="14" class="mono" fill="var(--accent)">0,3 → 1,2</text>
			<path d="M{tickX(1.2)} 88 L{tickX(1)} 140" stroke="var(--accent)" stroke-width="2" pathLength="1" class="a-draw" style="--d:600ms" />
			<circle cx={tickX(1)} cy="148" r="6" fill="var(--accent)" class="a-pop" style="--d:1300ms" />
		</g>
	</g>
	{/if}
	{#if step === 2}
	<g in:fade={{ duration: 420, delay: 160 }} out:fade={{ duration: 160 }}>
		<g class="anim">
			<rect x={tickX(2) + PX / 2} y="120" width={PX} height="56" fill="url(#out)" class="a-fade" />
			<circle cx={tickX(3.2)} cy="80" r="7" fill="var(--danger)" class="a-drop" style="--d:300ms" />
			<text x={tickX(3.2) + 8} y="60" text-anchor="end" font-size="14" class="mono" fill="var(--danger)">0,8 → 3,2</text>
			<path d="M{tickX(3.2)} 88 L{tickX(3)} 132 L{tickX(2) + 6} 150" stroke="var(--danger)" stroke-width="2" fill="none" pathLength="1" class="a-draw" style="--d:900ms" />
			<text x={tickX(3)} y="200" text-anchor="middle" font-size="13" fill="var(--danger)">fuori scala</text>
			<text x={X0} y="290" text-anchor="middle" font-size="15" fill="var(--text)" class="a-fade" style="--d:1700ms">0,8 diventa 2, come se valesse 0,5</text>
		</g>
	</g>
	{/if}
	<defs><pattern id="out" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="6" stroke="var(--danger)" stroke-opacity=".35" stroke-width="2" /></pattern></defs>
</svg>

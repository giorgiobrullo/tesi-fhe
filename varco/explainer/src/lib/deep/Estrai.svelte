<script lang="ts">
	import { fade } from 'svelte/transition';
	import BootSteps from './BootSteps.svelte';
	let { step }: { step: number } = $props();
	const long = [7, 30, 2, 51, 19, 44, 8, 60, 13, 27, 5, 38, 49, 21, 11, 56];
	const LX = 150, CW = 40;
	const lx = (i: number) => LX + i * CW;
	const head = $derived(
		['estrazione: il coefficiente 0 diventa un cifrato LWE di f(2)', 'il cifrato estratto usa la chiave lunga, L = 16 numeri', 'cambio di chiave: ogni coefficiente in cifre piccole', 'di nuovo un cifrato sotto s, pronto per un altro PBS'][step]
	);
</script>

<svg viewBox="0 0 900 560">
	<BootSteps x={135} y={510} active={step === 0 ? 2 : 3} />
	<g class="anim" style="opacity:{step >= 3 ? 0 : 1}"><text x={LX - 14} y="112" text-anchor="end" font-size="20" font-family="var(--serif)" font-style="italic" fill="var(--text)">a′</text></g>
	{#each long as v, i (i)}
		<g style="transform:translate({step >= 3 ? 330 + (i % 2) * 60 - lx(i) : 0}px,{step >= 3 ? 250 : 0}px);opacity:{step >= 3 ? 0 : 1};transition:transform .9s cubic-bezier(.4,.1,.2,1) {step >= 3 ? i * 30 : 0}ms,opacity .4s ease {step >= 3 ? 600 + i * 30 : 0}ms">
			<g class="unroll" style="animation-delay:{i * 45}ms">
				<rect x={lx(i)} y="90" width={CW - 5} height="40" rx="7" fill="var(--panel)" stroke={step === 2 && i === 5 ? 'var(--accent)' : 'var(--line)'} stroke-width={step === 2 && i === 5 ? 2.5 : 1} />
				<text x={lx(i) + (CW - 5) / 2} y="116" text-anchor="middle" font-size="14" class="mono" fill="var(--text)">{v}</text>
			</g>
		</g>
	{/each}
	<g class="anim" style="opacity:{step >= 3 ? 0 : 1}">
		<text x={LX - 14} y="168" text-anchor="end" font-size="20" font-family="var(--serif)" font-style="italic" fill="var(--text)">b′</text>
		<rect x={LX} y="146" width={CW - 5} height="40" rx="7" fill="var(--panel)" stroke="var(--line)" />
		<text x={LX + 17} y="172" text-anchor="middle" font-size="14" class="mono" fill="var(--text)">42</text>
	</g>
	<g class="anim" style="opacity:{step >= 1 && step <= 2 ? 1 : 0}">
		<text x={LX - 14} y="232" text-anchor="end" font-size="20" font-family="var(--serif)" font-style="italic" fill="var(--text)">S</text>
		{#each long as _, i (i)}<rect x={lx(i)} y="210" width={CW - 5} height="40" rx="7" fill="var(--m3)" />{/each}
		<text x={LX} y="284" font-size="15" fill="var(--secondary)">la chiave lunga: L numeri invece degli n della chiave corta</text>
	</g>
	<g class="anim" style="opacity:{step === 2 ? 1 : 0}">
		<path d="M{lx(5) + 17} 132 V204" stroke="var(--accent)" stroke-dasharray="4 4" />
		<g transform="translate({LX} 360)" class="mono">
			<text x="0" y="0" font-size="19" fill="var(--text)">a′₅ = 44 = 4·10 + 4</text>
			<text x="0" y="36" font-size="17" font-family="var(--sans)" fill="var(--text)">cifratura di 44·S₅ = 4 × (cifratura di 10·S₅) + 4 × (cifratura di S₅)</text>
			<text x="0" y="72" font-size="15" font-family="var(--sans)" fill="var(--secondary)">i cifrati della chiave si moltiplicano solo per pezzi da 0 a 9, e il rumore resta basso</text>
		</g>
	</g>
	<g class="anim" style="opacity:{step >= 3 ? 1 : 0};transition-delay:{step >= 3 ? 1000 : 0}ms">
		<text x="316" y="364" text-anchor="end" font-size="20" font-family="var(--serif)" font-style="italic" fill="var(--text)">a</text>
		{#each [4, 9] as v, i (i)}
			<rect x={330 + i * 60} y="340" width="54" height="44" rx="9" fill="var(--panel)" stroke="var(--accent)" stroke-width="1.5" />
			<text x={357 + i * 60} y="368" text-anchor="middle" font-size="17" class="mono" fill="var(--text)">{v}</text>
		{/each}
		<text x="316" y="420" text-anchor="end" font-size="20" font-family="var(--serif)" font-style="italic" fill="var(--text)">b</text>
		<rect x="330" y="396" width="54" height="44" rx="9" fill="var(--panel)" stroke="var(--accent)" stroke-width="1.5" />
		<text x="357" y="424" text-anchor="middle" font-size="17" class="mono" fill="var(--text)">23</text>
		<text x="460" y="368" font-size="15" fill="var(--secondary)">dimensione n: pronto per un'altra rotazione</text>
	</g>
</svg>

<style>
	.unroll{opacity:0;animation:unroll .45s ease forwards}
	@keyframes unroll{from{opacity:0;transform:translateX(-10px)}to{opacity:1;transform:none}}
	@media (prefers-reduced-motion:reduce){.unroll{animation:none;opacity:1}}
</style>

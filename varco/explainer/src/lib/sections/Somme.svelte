<script lang="ts">
	let { step }: { step: number } = $props();
	const X0 = 60, W = 420, MAX = 10;
	const x = (e: number) => X0 + (Math.min(e, MAX) / MAX) * W;
	const noise = $derived([2, 6, 9.5][step]);
	const label = $derived(['errore 1 + 1 = 2', 'moltiplicato per 3: errore 6', 'altre operazioni: oltre il margine'][step]);
	const ok = $derived(noise < 8);
</script>

<svg viewBox="0 0 540 330">
	<g font-size="14" class="mono">
		<rect x="40" y="30" width="140" height="56" rx="10" fill="var(--panel)" stroke="var(--line)" />
		<text x="110" y="54" text-anchor="middle" fill="var(--text)">m = 2</text>
		<text x="110" y="74" text-anchor="middle" fill="var(--secondary)">errore 1</text>
		<text x="200" y="64" text-anchor="middle" font-size="22" fill="var(--secondary)">+</text>
		<rect x="220" y="30" width="140" height="56" rx="10" fill="var(--panel)" stroke="var(--line)" />
		<text x="290" y="54" text-anchor="middle" fill="var(--text)">m = 1</text>
		<text x="290" y="74" text-anchor="middle" fill="var(--secondary)">errore 1</text>
		<text x="380" y="64" text-anchor="middle" font-size="22" fill="var(--secondary)">=</text>
		<rect x="400" y="30" width="110" height="56" rx="10" fill="var(--panel)" stroke="var(--accent)" />
		<text x="455" y="54" text-anchor="middle" fill="var(--accent)">m = 3</text>
		<text x="455" y="74" text-anchor="middle" fill="var(--accent)">errore 2</text>
	</g>
	<text x={X0} y="150" font-size="13" fill="var(--secondary)">rumore accumulato</text>
	<rect x={X0} y="166" width={W} height="34" rx="8" fill="var(--subtle)" />
	<rect x={x(8)} y="166" width={X0 + W - x(8)} height="34" rx="8" fill="var(--danger)" opacity=".12" />
	<line x1={x(8)} y1="158" x2={x(8)} y2="210" stroke="var(--danger)" stroke-dasharray="4 4" />
	<text x={x(8)} y="228" text-anchor="middle" font-size="12" fill="var(--danger)">margine: 8</text>
	<rect x={X0} y="166" width="1" height="34" class="anim" style="transform-box:fill-box;transform-origin:left;transform:scaleX({x(noise) - X0})" fill={ok ? 'var(--accent)' : 'var(--danger)'} />
	{#each [0, 2, 4, 6, 8, 10] as t (t)}
		<text x={x(t)} y="252" text-anchor="middle" font-size="12" class="mono" fill="var(--secondary)">{t}</text>
	{/each}
	<text x="270" y="300" text-anchor="middle" font-size="16" font-weight="600" fill={ok ? 'var(--text)' : 'var(--danger)'}>{label}</text>
</svg>

<script lang="ts">
	let { step }: { step: number } = $props();
	const C = 200, R = 140, Q = 64;
	const ang = (p: number) => (p / Q) * 360;
	const pos = (p: number, r: number) => {
		const t = ((ang(p) - 90) * Math.PI) / 180;
		return [C + r * Math.cos(t), C + r * Math.sin(t)];
	};
	const needle = $derived([null, 33, 45, 33, 41][step] as number | null);
	const color = $derived(step === 4 ? 'var(--danger)' : step === 2 ? 'var(--secondary)' : 'var(--accent)');
	const caption = $derived(
		[
			'quattro messaggi, quattro posti: 0, 16, 32, 48',
			'messaggio 2: 32 più un errore di 1 → 33',
			'più il numero della chiave, 12 → il server vede 45',
			'45 − 12 = 33, il posto più vicino è 32 → messaggio 2',
			'con errore 9: 41, più vicino a 48 → messaggio 3, sbagliato'
		][step]
	);
	const sectors = [0, 1, 2, 3];
</script>

<svg viewBox="0 0 400 420">
	{#each sectors as m (m)}
		{@const a0 = pos(m * 16 - 8, R)}{@const a1 = pos(m * 16 + 8, R)}
		<path d="M{C} {C} L{a0[0]} {a0[1]} A{R} {R} 0 0 1 {a1[0]} {a1[1]}Z" fill="var(--m{m})" opacity=".75" />
		{@const lp = pos(m * 16, R + 22)}
		<text x={lp[0]} y={lp[1] + 5} text-anchor="middle" font-size="14" class="mono" fill="var(--text)">{m * 16}</text>
		{@const mp = pos(m * 16, R * 0.62)}
		<text x={mp[0]} y={mp[1] + 5} text-anchor="middle" font-size="14" fill="var(--secondary)">m = {m}</text>
	{/each}
	<circle cx={C} cy={C} r={R} fill="none" stroke="var(--line)" />
	{#each [8, 24, 40, 56] as b (b)}
		{@const e = pos(b, R)}
		<line x1={C} y1={C} x2={e[0]} y2={e[1]} stroke="var(--secondary)" stroke-dasharray="3 4" stroke-width="1" />
	{/each}
	<g class="anim" style="transform-origin:{C}px {C}px;transform:rotate({ang(needle ?? 0)}deg);opacity:{needle === null ? 0 : 1}">
		<line x1={C} y1={C} x2={C} y2={C - R + 8} stroke={color} stroke-width="3.5" stroke-linecap="round" />
		<circle cx={C} cy={C - R + 8} r="7" fill={color} />
	</g>
	<circle cx={C} cy={C} r="5" fill="var(--text)" />
	{#if needle !== null}
		<text x={C} y={C + 32} text-anchor="middle" font-size="20" font-weight="600" class="mono" fill={color}>{step === 2 ? '45 ?' : needle}</text>
	{/if}
	<text x={C} y="408" text-anchor="middle" font-size="13" fill="var(--secondary)">{caption}</text>
</svg>

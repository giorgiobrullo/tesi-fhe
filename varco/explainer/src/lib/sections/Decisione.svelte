<script lang="ts">
	let { step }: { step: number } = $props();
	const X0 = 70, SC = 5.4, T = 30;
	const q1 = [18, 46, 61], q2 = [38, 42, 64];
	const vals = $derived(step >= 3 ? q2 : q1);
	const names = ['A', 'B', 'C'];
	const win = $derived(vals.indexOf(Math.min(...vals)));
	const accepted = $derived(vals[win] <= T);
</script>

<svg viewBox="0 0 520 330">
	<rect x={X0} y="40" width={T * SC} height="200" fill="var(--accent)" opacity={step >= 2 ? 0.08 : 0} class="anim" />
	{#each names as n, i (n)}
		{@const y = 70 + i * 60}
		<text x={X0 - 16} y={y + 6} text-anchor="end" font-size="16" font-weight="600" fill="var(--text)">{n}</text>
		<rect x={X0} y={y - 12} width="1" height="24" class="anim" style="transform-box:fill-box;transform-origin:left;transform:scaleX({vals[i] * SC})" fill={step >= 1 && i === win ? 'var(--accent)' : 'var(--line)'} />
		<text x={X0 + vals[i] * SC + 10} y={y + 6} font-size="15" class="mono anim" fill="var(--text)">{vals[i]}</text>
	{/each}
	<line x1={X0} y1="250" x2={X0 + 72 * SC} y2="250" stroke="var(--secondary)" />
	<text x={X0 + 72 * SC} y="270" text-anchor="end" font-size="12" fill="var(--secondary)">score: più basso, più simile</text>
	<g class="anim" style="opacity:{step >= 2 ? 1 : 0}">
		<line x1={X0 + T * SC} y1="36" x2={X0 + T * SC} y2="252" stroke="var(--text)" stroke-dasharray="5 4" />
		<text x={X0 + T * SC} y="28" text-anchor="middle" font-size="13" fill="var(--text)">soglia 30</text>
	</g>
	<text x="260" y="310" text-anchor="middle" font-size="17" font-weight="600" fill={accepted ? 'var(--success)' : 'var(--danger)'} class="anim" style="opacity:{step >= 2 ? 1 : 0}">
		{accepted ? `${vals[win]} ≤ 30: entra ${names[win]}` : `${vals[win]} > 30: risposta 0, rifiuto`}
	</text>
</svg>

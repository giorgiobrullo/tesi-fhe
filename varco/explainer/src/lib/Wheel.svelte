<script lang="ts" module>
	export type Coef = { label: string; tone: number | null };
</script>

<script lang="ts">
	// Accumulator drawn as a wheel of 2L = 32 addresses. Addresses 0..15 read the 16 coefficients,
	// addresses 16..31 read the same coefficients with the sign changed (X^L = -1).
	let {
		coeffs,
		exp = 0,
		hatch = () => false,
		windowAddrs = [] as number[],
		cx = 200,
		cy = 200,
		r1 = 176,
		r0 = 112,
		showNums = true,
		pointer = true,
		bare = false
	}: {
		coeffs: Coef[];
		exp?: number;
		hatch?: (a: number) => boolean;
		windowAddrs?: number[];
		cx?: number;
		cy?: number;
		r1?: number;
		r0?: number;
		showNums?: boolean;
		pointer?: boolean;
		bare?: boolean;
	} = $props();
	// keep labels readable: those that end up in the lower half of the wheel are turned the right way up
	const upright = (a: number) => {
		const d = ((((a + exp) * (360 / 32)) % 360) + 360) % 360;
		return d > 90 && d < 270 ? 180 : 0;
	};
	const N = 32, ST = 360 / N;
	const neg = (l: string) => (l === '0' ? '0' : l.startsWith('−') ? l.slice(1) : '−' + l);
	const at = (a: number): Coef => (a < 16 ? coeffs[a] : { label: neg(coeffs[a - 16].label), tone: coeffs[a - 16].tone });
	const pt = (r: number, d: number) => {
		const t = ((d - 90) * Math.PI) / 180;
		return [cx + r * Math.cos(t), cy + r * Math.sin(t)];
	};
	const secs = $derived(
		Array.from({ length: N }, (_, a) => {
			const p1 = pt(r1, (a - 0.5) * ST), p2 = pt(r1, (a + 0.5) * ST), p3 = pt(r0, (a + 0.5) * ST), p4 = pt(r0, (a - 0.5) * ST);
			return { a, d: `M${p1} A${r1} ${r1} 0 0 1 ${p2} L${p3} A${r0} ${r0} 0 0 0 ${p4}Z`, c: at(a), lp: pt((r1 + r0) / 2 + 3, a * ST), np: pt(r0 - 12, a * ST) };
		})
	);
	const fill = (c: Coef, a: number) => (hatch(a) ? 'url(#wh-hatch)' : c.tone === null ? 'var(--subtle)' : `var(--m${c.tone})`);
</script>

<defs>
	<pattern id="wh-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
		<rect width="6" height="6" fill="var(--mirror)" />
		<line x1="0" y1="0" x2="0" y2="6" stroke="var(--line)" stroke-width="2" />
	</pattern>
</defs>
<g class="anim" style="transform-origin:{cx}px {cy}px;transform:rotate({exp * ST}deg)">
	{#each secs as s (s.a)}
		<path d={s.d} style="transition:fill .5s ease {s.a * 15}ms" fill={fill(s.c, s.a)} stroke={windowAddrs.includes(s.a) ? 'var(--accent)' : 'var(--background)'} stroke-width={windowAddrs.includes(s.a) ? 2 : 1.2} />
		{#if !bare && !hatch(s.a)}
			<text x={s.lp[0]} y={s.lp[1]} text-anchor="middle" dominant-baseline="middle" font-size="11.5" class="mono" fill="var(--text)" transform="rotate({s.a * ST + upright(s.a)} {s.lp[0]} {s.lp[1]})">{s.c.label}</text>
		{/if}
		{#if !bare && showNums && s.a % 4 === 0}<text x={s.np[0]} y={s.np[1]} text-anchor="middle" dominant-baseline="middle" font-size="10.5" class="mono" fill="var(--secondary)" transform="rotate({s.a * ST + upright(s.a)} {s.np[0]} {s.np[1]})">{s.a}</text>{/if}
	{/each}
</g>
{#if pointer}<polygon points="{cx},{cy - r1 - 18} {cx - 11},{cy - r1 - 36} {cx + 11},{cy - r1 - 36}" fill="var(--accent)"/>{/if}

<script lang="ts">
	import favicon from '#lib/assets/favicon.svg';
	import '@fontsource-variable/geist';
	import '@fontsource-variable/geist-mono';
	import '@fontsource-variable/source-serif-4/opsz.css';
	import '#lib/style.css';
	import { page } from '$app/state';
	import { resolve } from '$app/paths';
	import type { LayoutProps } from './$types';

	let { children }: LayoutProps = $props();
	const full = $derived(page.url.pathname.includes('/sintesi'));
</script>

<svelte:head>
	<link rel="icon" href={favicon} />
</svelte:head>

{#if !full}
	<header class="topbar"><div class="bar">
		<a class="brand" href={resolve('/')} aria-label="Varco, come funziona">
			<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 21h16M6 21V4l9-2v19M15 5h3v16M11 12v1" /></svg>
			<span>Varco</span>
		</a>
		<nav aria-label="Sezioni del sito">
			<a href={resolve('/')} aria-current="page">Come funziona</a>
			<a class="wide" href={resolve('/sintesi')}>Sintesi</a>
			<a href="https://varco.giorgiobrullo.dev/demo">Demo</a>
			<a href="https://varco.giorgiobrullo.dev/app/">App</a>
		</nav>
	</div></header>
{/if}

{@render children()}

<style>
	.topbar{position:sticky;top:0;z-index:20;height:64px;background:color-mix(in srgb,var(--background) 94%,transparent);backdrop-filter:saturate(1.6) blur(14px);-webkit-backdrop-filter:saturate(1.6) blur(14px)}
	.bar{max-width:1500px;height:100%;margin:0 auto;padding:0 3vw;display:flex;align-items:center;justify-content:space-between;gap:20px}
	.brand{display:flex;align-items:center;gap:10px;font-size:20px;font-weight:650;letter-spacing:-.5px;color:var(--text);text-decoration:none}
	.brand svg{width:23px;height:23px;stroke:currentColor;stroke-width:1.65;fill:none;stroke-linecap:round;stroke-linejoin:round}
	nav{display:flex;gap:22px}
	nav a{font-size:14px;text-decoration:none;color:var(--secondary);white-space:nowrap}
	nav a:hover{color:var(--text)}
	nav a[aria-current=page]{color:var(--text);font-weight:550}
	@media (max-width:760px){.topbar{height:56px}.bar{padding:0 20px}nav{gap:14px}nav a{font-size:13px}}
	@media (max-width:560px){nav .wide{display:none}}
</style>

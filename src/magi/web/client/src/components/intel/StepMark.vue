<script setup lang="ts">
// The mark of a step, by its kind: an access is a circle, a secret a diamond, an effect a square, a goal a hexagon. Drawn
// around the origin of the SVG that holds it.
defineProps<{ kind: string }>()
const FORMS: Record<string, string> = {
  access: 'M-12 0a12 12 0 1 0 24 0a12 12 0 1 0 -24 0z',
  secret: 'M0 -14.5L14.5 0L0 14.5L-14.5 0z',
  effect: 'M-11.5 -11.5H11.5V11.5H-11.5z',
  goal: 'M-7 -12.5H7L14 0L7 12.5H-7L-14 0z',
  fold: 'M-13 -8H13V8H-13z',
}
const SIGNS: Record<string, string[]> = {
  access: ['m10 17 5-5-5-5', 'M15 12H3', 'M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4'],
  secret: ['M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z'],
  effect: ['M15.914 4a1.5 1.5 0 0 0-2.474-1.561l-9 9A1.5 1.5 0 0 0 5.5 14h4.002a.5.5 0 0 1 .471.666L8.086 20a1.5 1.5 0 0 0 2.475 1.56l9-9A1.5 1.5 0 0 0 18.5 10h-3.997a.5.5 0 0 1-.472-.667z'],
  goal: ['M4 22V4a1 1 0 0 1 .4-.8A6 6 0 0 1 8 2c3 0 5 2 7.333 2q2 0 3.067-.8A1 1 0 0 1 20 4v10a1 1 0 0 1-.4.8A6 6 0 0 1 16 16c-3 0-5-2-8-2a6 6 0 0 0-4 1.528'],
  fold: ['M4 12h.01', 'M12 12h.01', 'M20 12h.01'],
}
</script>

<template>
  <g>
    <path class="form" :d="FORMS[kind]" />
    <g class="form-icon" transform="scale(0.5) translate(-12 -12)"><path v-for="d in SIGNS[kind]" :key="d" :d="d" /></g>
  </g>
</template>

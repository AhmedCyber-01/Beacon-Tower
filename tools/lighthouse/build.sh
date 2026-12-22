#!/usr/bin/env bash
# Renders the lighthouse and packs it for the dashboard. Takes about 45 minutes on four cores.
# Needs: pip install bpy OpenEXR pillow numpy, and ffmpeg.
set -euo pipefail
cd "$(dirname "$0")"
OUT=../../backend/dashboard/lighthouse
mkdir -p renders/sea
python scene.py solo 2560 64 island
python scene.py solo 2560 48 buoy
python scene.py sky 2560 40
python scene.py glow 1600 20 all
python scene.py sea 1600 8 1 217 2
python pack.py renders "$OUT" beam,still,glow,water
# Repeat a few frames at both ends, so the in-between frames are right where the loop joins.
mkdir -p renders/loop
for i in $(seq 0 99); do
  ln -sf "../png/$(printf %04d $(((i + 94) % 96))).png" "renders/loop/$(printf %04d "$i").png"
done
ffmpeg -y -framerate 12 -i renders/loop/%04d.png \
  -vf "minterpolate=fps=24:mi_mode=mci:mc_mode=aobmc:vsbmc=1:scd=none,trim=start_frame=2:end_frame=194,setpts=PTS-STARTPTS" \
  -c:v libvpx-vp9 -crf 22 -b:v 0 -g 192 -row-mt 1 -pix_fmt yuv420p "$OUT/water.webm"

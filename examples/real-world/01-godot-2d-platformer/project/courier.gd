extends RefCounted

var tile := 0
var seeds := 0
var finished := false
var seed_tiles := [3, 7, 11]
var exit_tile := 14

func step(move_axis: int, jump: bool) -> void:
	if finished:
		return
	if move_axis > 0:
		tile += 1
	elif move_axis < 0 and tile > 0:
		tile -= 1
	if jump and tile in [5, 9]:
		tile += 1
	if tile in seed_tiles:
		seeds += 1
		seed_tiles.erase(tile)
	if seeds >= 3 and tile >= exit_tile:
		finished = true

func checksum() -> int:
	return tile + seeds * 100 + (1 if finished else 0)

extends CharacterBody2D
const JUMP_IMPULSE = 13.75
func harbor_jump():
    velocity.y = -JUMP_IMPULSE

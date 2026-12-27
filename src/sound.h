#pragma once
enum class Sfx { Move, Accept, Back, Alert, Done, Boot };
void playSound(Sfx s);      // sounds are synthesised, no audio files needed

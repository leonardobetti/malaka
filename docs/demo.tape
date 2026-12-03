# Reproducible terminal recording for Malaka CLI + TUI.
# Run from the repository root: `vhs docs/demo.tape`

Output docs/demo.gif

Require malaka-cli

Set Shell "bash"
Set FontSize 15
Set Width 1100
Set Height 680
Set Theme "TokyoNight"
Set Padding 20
Set TypingSpeed 40ms

Hide
Type "rm -rf /tmp/malaka-demo && mkdir -p /tmp/malaka-demo && cd /tmp/malaka-demo"
Enter
Type "printf 'Quarterly keys and recovery notes\n' > notes.txt"
Enter
Type "clear"
Enter
Show

# 1. Lock a file (no-echo prompt + zxcvbn strength feedback + original untouched)
Type "malaka-cli lock notes.txt"
Enter
Sleep 600ms
Type "correct-horse-battery-staple"
Enter
Sleep 800ms
Type "correct-horse-battery-staple"
Enter
Sleep 1800ms

# 2. Inspect the .mlk v1 header without a passphrase
Type "malaka-cli inspect notes.mlk"
Enter
Sleep 2000ms

# 3. Unlock back to the original filename (auto-suffixed so notes.txt is preserved)
Type "malaka-cli unlock notes.mlk"
Enter
Sleep 600ms
Type "correct-horse-battery-staple"
Enter
Sleep 1800ms

# 4. Launch the interactive Ratatui TUI
Type "malaka-cli"
Enter
Sleep 1500ms
Down
Sleep 600ms
Tab
Sleep 900ms
Tab
Sleep 900ms
Type "q"
Sleep 800ms

Hide
Type "cd / && rm -rf /tmp/malaka-demo"
Enter

# localnite-launcher
A bring your own DLL(s) CLI for launching old Fortnite versions on Linux.

# How to use?
For Clients:
```text
./localnite-launcher --buildpath "<path to folder containing FortniteGame and Engine folders>" --dll <path to desired dll to inject (typically a ssl bypass)> --inject-delay <milliseconds it takes for aforementioned DLL to be injected> --helpers --debug --email "<your email/username>" --password "<your password>"
```
For Servers:
```text
./localnite-launcher --buildpath "<path to folder containing FortniteGame and Engine folders>" --dll <path to what should be your ssl bypass, injected before server> --inject-delay <milliseconds it takes for the DLL specificied in --dll to be injected> --helpers --debug --server --server-dll "<path to your game server dll, this injects when the game logs in>" --email <email/username for your host account> --password <password to the host account>
```

# My game won't launch!
I have not tested this outside of chapter 1 so there may be issues with chapter 2 and later, if you are sure it is not user error (ie. proton ge or another component), submit a issue providing logs from ~/.local/share/localnite (with any credentials removed) and what you were doing when the problem occurred.

# Credits
[proton-injector](https://github.com/jokelbaf/proton-injector), Used when injecting the DLL specified in --dll

[proton-ge-custom](https://github.com/gloriouseggroll/proton-ge-custom), Used to run Fortnite itself.

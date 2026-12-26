# Q64P real-time CLI trigger

From the repository root, send a text payload through the Q64P demo over a
localhost UDP/IP socket:

```sh
make realtime MESSAGE="Hello from Q64P"
```

The receiver verifies the demo frame and returns an ACK. `MESSAGE` may contain
up to 1,400 bytes. The default `make udp` target remains the full self-test and
burst benchmark.

This is a local demonstration using the public, unaudited demo cipher; it is not
an integration with the ChatGPT app and must not be used for production secrets.

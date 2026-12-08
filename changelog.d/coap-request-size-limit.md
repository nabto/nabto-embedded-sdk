### Security
 * CoAP request bodies are now limited to 1 MB. A body sent in Block1 chunks
   is reassembled in memory before the resource handler is called, and there
   was no limit, so a single client could make the device allocate memory
   until it ran out. A larger request is answered with 4.13 Request Entity Too
   Large and never reaches the handler.

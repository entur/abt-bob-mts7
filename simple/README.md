# `Simple` artifacts
Support for creating a simple (low-level) MTS7 card representation. The card essentially consists of APDU command and responses.

This approach considerably simplifies the clients. Advantages:

 * Not longer necessary:
   * parse TLV and CBOR content
   * maintaining a list of issuer certificates
   * EC / RSA signature verification
 * Centralized logic
 * Low-level debugging
 
Disadvantages:

 * Increased data transfer size 

## Reader
Talks to the MTS7 card:

 * issues the relevant commands
    * select
    * get (next) data
    * internal authenticate
 * only looks at APDU response codes
    * issues `continue` type commands in case a single response is split into multiple responses
 * does not parse APDU response data

## Bulk reader
`simple-bulk-reader` reads the card like the reader, and gets the same exchanges, but for the order. It sends several commands in one message (see [reading a card in bulk](../docs/BULK_READ.md)). For a transport where each message takes a while, such as MQTT to a card reader, and for cards which are nearly all of the same kind, as the message is made for what those answer.

 * `Mts7BulkExchange` is the transport: it sends a list of commands (`Mts7BulkCommand`) in one message, and returns the responses. A command can have an expected status: if the card responds with another, the card reader is not to send the commands after it
 * `Mts7BulkApduExchangesFactory` reads a card which does as expected in one message, and any other card with `Mts7ApduExchangesFactory`

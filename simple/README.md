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
`simple-bulk-reader` reads the card like the reader, and gets the same exchanges, but sends several commands in one message (see [reading a card in bulk](../docs/BULK_READ.md)). For a transport where each message takes a while, such as MQTT to a reader which holds the card.

 * `Mts7BulkExchange` is the transport: it sends a list of commands in one message, each with the status words which let the next be sent
 * `Mts7BulkApduExchangesFactory` reads a card which does as the cards seen so far do in one message
 * `Mts7BulkInternalAuthenticateFirstApduExchangesFactory` sends internal authenticate before the MTB, which saves messages and commands in some cases, and assumes that the card returns its MTB after it has signed

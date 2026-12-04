package no.entur.abt.bob.mts7.simple.reader;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.SecureRandom;
import java.util.Random;

import no.entur.abt.bob.mts7.api.exception.InsufficientCardCommandsException;
import no.entur.abt.bob.mts7.api.exception.MalformedCardResponseException;
import no.entur.abt.bob.mts7.api.exception.Mts7Exception;
import no.entur.abt.bob.mts7.api.exception.UnableToSelectApplicationException;
import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.api.apdu.CommandAPDU;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.tlv.parser.LenientTlvPullParser;

/**
 * 
 * Factory which issues commands to an MTS7 card and collects the responses without analyzing anything more than the response codes.
 * <p>
 * Instances are thread safe (as long as the {@linkplain Random} is, which {@linkplain SecureRandom} is), so a single instance can be shared by all card
 * readers.
 *
 */

public class Mts7ApduExchangesFactory {

	// The commands are sent, recorded in the exchanges and put in exceptions as copies (clone), as all of those are handed to others: the card which is read,
	// and whoever gets the exchanges. A change to one of them is then not a change to what this library sends from then on.

	// with Le, so that a card which can returns its File Management Data (MTS7 section 4.1.1)
	private static final byte[] SELECT_BOB_COMMAND = new byte[] { 0x00, (byte) 0xA4, 0x04, 0x00, 0x06, (byte) 0xA0, 0x00, 0x00, 0x07, (byte) 0x81, 0x01, 0x00 };
	// GET DATA of the application-related data (6E), for a card whose select application response does not have it (MTS7 section 4.1.1)
	private static final byte[] GET_APPLICATION_RELATED_DATA_COMMAND = new byte[] { 0x00, (byte) 0xCA, 0x00, 0x6E, 0x00 };
	private static final byte[] GET_NEXT_DATA_COMMAND = new byte[] { 0x00, (byte) 0xCC, 0x7F, 0x21, 0x00, 0x00, 0x00 };
	private static final byte[] GET_RESPONSE_COMMAND = new byte[] { 0x00, (byte) 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00 };

	// Extended length support is optional for the PICC (MTS7 section 3.1.4), and a PICC which does not support it rejects a command with an extended Le
	// with 6700 (wrong length). Then the command is repeated with a short Le (0x00, i.e. up to 256 bytes), relying on response chaining (MTS7 section 2.1).
	private static final byte[] GET_NEXT_DATA_SHORT_LENGTH_COMMAND = new byte[] { 0x00, (byte) 0xCC, 0x7F, 0x21, 0x00 };
	private static final byte[] GET_RESPONSE_SHORT_LENGTH_COMMAND = new byte[] { 0x00, (byte) 0xC0, 0x00, 0x00, 0x00 };
	private static final byte[] INTERNAL_AUTHENTICATE_COMMAND_PREFIX = new byte[] { 0x00, (byte) 0x88, 0x00, 0x00, 0x20 };
	private static final byte[] INTERNAL_AUTHENTICATE_COMMAND_POSTFIX = new byte[] { 0x00 };

	/**
	 * The maximum number of GET RESPONSE commands for a single command. A card which keeps saying that there is more data must not keep the reader busy
	 * forever. A real response is a few parts; with a typical maximum response length of a few hundred bytes this allows tens of kilobytes.
	 */

	protected static final int MAX_GET_RESPONSE_COMMANDS = 256;

	// the File Management Data (64), and the application-related data (6E), in it or as such
	private static final int FILE_MANAGEMENT_TEMPLATE = 0x64;
	private static final int APPLICATION_RELATED_DATA = 0x6E;

	protected final Random random;

	/**
	 * @param random where the challenge of each read comes from. A verifier of the exchanges relies on the challenge being new for each read, and impossible
	 *               to know beforehand (see <code>docs/TRUST_CHAIN.md</code>), so this is to be a {@linkplain SecureRandom}, or for tests only
	 */

	public Mts7ApduExchangesFactory(Random random) {
		this.random = random;
	}

	/**
	 * A factory which makes the challenge of each read with a new {@linkplain SecureRandom}.
	 */

	public Mts7ApduExchangesFactory() {
		this(new SecureRandom());
	}

	/**
	 * Read the card: select application, the application-related data if the select application response does not have it, the first MTB, and internal
	 * authenticate.
	 * <p>
	 * A card which is not valid is to blame for that, whatever else it did: if the rest of the select application response could not be retrieved, the card is
	 * read on, and the application-related data retrieved with GET DATA. A card which rejects every length which a command can be sent with (6700) is to blame
	 * for that, so that it cannot make itself unreadable and have the reader blamed.
	 *
	 * @param mts7Exchange              the card
	 * @param selectApplicationResponse the response to select application, if it has already been sent, otherwise null
	 * @return the exchanges
	 * @throws IOException   if the card cannot be reached
	 * @throws Mts7Exception if the card does not respond with success ({@linkplain no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception}, a problem on the card
	 *                       side), or the response could not be retrieved ({@linkplain no.entur.abt.bob.mts7.api.exception.ReaderMts7Exception}, a problem with the
	 *                       reader)
	 */

	public Mts7ApduExchanges createCard(Mts7Exchange mts7Exchange, byte[] selectApplicationResponse) throws IOException, Mts7Exception {
		DefaultMts7Exchange card = new DefaultMts7Exchange(mts7Exchange);

		byte[] selectApplication = handleSelectApplication(selectApplicationResponse, card);
		if (selectApplication == null || !hasApplicationRelatedData(selectApplication)) {
			handleGetApplicationRelatedDataIfPossible(card);
		}

		handleGetNextData(card);

		handleInternalAuthenticate(card, createInternalAuthenticateCommand());

		return card;
	}

	/**
	 * Authenticate the card (MTS7 section 4.1.4): the card signs the challenge with its private key, which is checked with the public key in the MTB.
	 *
	 * @param card    the card
	 * @param command INTERNAL AUTHENTICATE with the challenge
	 * @return the complete response, with the status word
	 * @throws IOException   if the card cannot be reached
	 * @throws Mts7Exception if the card does not respond with success ({@linkplain UnexpectedCardResponseException}, a problem on the card side)
	 */

	protected byte[] handleInternalAuthenticate(Mts7Exchange card, byte[] command) throws IOException, Mts7Exception {
		// 4.1.4. INTERNAL AUTHENTICATE
		// The INTERNAL AUTHENTICATE command is used to authenticate the PICC to the terminal using the
		// cardholder private key.
		// The Authentication Input to INTERNAL AUTHENTICATE is generated by the terminal and SHALL be
		// a SHA-256 hash. Appendix B outlines an example of a JSON object containing appropriate
		// information.
		// • For ECDSA-capable PICCs the hash value is used as Authentication Input,
		// • For PICCs relying on RSA the Travel card application MUST pad the Authentication Input to
		// the length of the modulus in accordance with PKCS#1 version 1.5. The Travel card application
		// MUST also verify the Authentication Input is in compliance with PKCS#1 provisions or
		// otherwise reject the operation.

		// a card whose maximum response length is less than an RSA signature (256 bytes) returns it in parts (MTS7 section 2.1)
		return transceiveAll(card, command, null, GET_RESPONSE_SHORT_LENGTH_COMMAND);
	}

	/**
	 * Get the first MTB (MTS7 sections 3.1.5 and 4.1.2), with an extended Le if the card supports it, which saves GET RESPONSE round trips.
	 *
	 * @param card the card
	 * @return the complete response, with the status word
	 * @throws IOException   if the card cannot be reached
	 * @throws Mts7Exception if the card does not respond with success ({@linkplain UnexpectedCardResponseException}, a problem on the card side)
	 */

	protected byte[] handleGetNextData(Mts7Exchange card) throws IOException, Mts7Exception {
		byte[] getNextData = GET_NEXT_DATA_COMMAND.clone();
		byte[] getNextDataResponse = transceive(card, getNextData);

		if (isWrongLength(getNextDataResponse)) {
			// The card does not support extended length. Wrong length is a checking error, so the command was not executed (ISO 7816-4 section 5.6) and the
			// current MTB is still the first; try again with short length, also for GET RESPONSE.
			return transceiveAll(card, GET_NEXT_DATA_SHORT_LENGTH_COMMAND.clone(), null, GET_RESPONSE_SHORT_LENGTH_COMMAND);
		}

		/**
		 * 4.1.3. GET RESPONSE If the status bytes from a GET DATA command is 61xx then there are more bytes to read than what is in the buffer. The remainder
		 * can be retrieved using GET RESPONSE
		 */

		return transceiveAll(card, getNextData, getNextDataResponse, GET_RESPONSE_COMMAND);
	}

	/**
	 * Select the application (MTS7 section 4.1.1).
	 *
	 * @param selectApplicationResponse the response, if select application has already been sent, otherwise null
	 * @param card                      the card
	 * @return the complete response, with the status word; or null if the card selected the application (61xx), but rejects GET RESPONSE with every length
	 *         (then the application-related data is to be retrieved with GET DATA, and the card is to blame if it does not return it)
	 * @throws IOException   if the card cannot be reached
	 * @throws Mts7Exception if the card does not select the application ({@linkplain UnableToSelectApplicationException}, a problem on the card side), or the
	 *                       command was not sent again with lengths which the card accepts ({@linkplain InsufficientCardCommandsException}, a problem with the
	 *                       reader)
	 */

	protected byte[] handleSelectApplication(byte[] selectApplicationResponse, DefaultMts7Exchange card) throws IOException, Mts7Exception {
		byte[] selectApplication = SELECT_BOB_COMMAND.clone();
		if (selectApplicationResponse != null) {
			checkResponse(selectApplication, selectApplicationResponse);
			card.add(selectApplication, selectApplicationResponse);
		}
		try {
			// File Management Data, if the card returns it, possibly in parts (MTS7 section 2.1)
			return transceiveAll(card, selectApplication, selectApplicationResponse, GET_RESPONSE_SHORT_LENGTH_COMMAND);
		} catch (UnexpectedCardResponseException e) {
			if ((e.getCommand()[1] & 0xFF) == 0xC0 && isWrongLength(e.getResponse())) {
				// The card has selected the application (61xx), but rejects GET RESPONSE with every length. Only the application-related data is needed
				// from the response, so the card gets to return it to GET DATA, and is to blame if it does not.
				return null;
			}
			throw new UnableToSelectApplicationException(e.getCommand(), e.getResponse());
		} catch (InsufficientCardCommandsException e) {
			if ((e.getCommand()[1] & 0xFF) == 0xC0) {
				// The card has selected the application (61xx), but the rest of its response could not be retrieved. Only the application-related data is
				// needed from it, which can also be retrieved with GET DATA.
				return null;
			}
			// the card did not execute select application, which everything else depends on
			throw e;
		}
	}

	/**
	 * Get the application-related data (6E), unless it could not be retrieved because of a problem with the reader, which is then left to whoever checks the
	 * card, as it is not needed to check it at door 2 or 3.
	 *
	 * @param card the card
	 * @return the response, with the status word, or null if it could not be retrieved
	 * @throws IOException   if the card cannot be reached
	 * @throws Mts7Exception if the card does not respond with success, also if it rejects every length of the command (a problem on the card side)
	 */

	protected byte[] handleGetApplicationRelatedDataIfPossible(Mts7Exchange card) throws IOException, Mts7Exception {
		try {
			return handleGetApplicationRelatedData(card);
		} catch (InsufficientCardCommandsException e) {
			return null;
		}
	}

	/**
	 * Get the application-related data (6E), for a card whose select application response does not have it (MTS7 section 4.1.1).
	 *
	 * @param card the card
	 * @return the response, with the status word
	 * @throws IOException   if the card cannot be reached
	 * @throws Mts7Exception if the card does not respond with success (a problem on the card side), or the response is shorter than a status word (a problem
	 *                       with the reader)
	 */

	protected byte[] handleGetApplicationRelatedData(Mts7Exchange card) throws IOException, Mts7Exception {
		return transceiveAll(card, GET_APPLICATION_RELATED_DATA_COMMAND.clone(), null, GET_RESPONSE_SHORT_LENGTH_COMMAND);
	}

	/**
	 * Send a command, and retrieve all of the response: the command is sent again if the card asks for another Le, and the rest of the response is retrieved
	 * with GET RESPONSE for as long as the card says that there is more (61xx), which every card supports for any command (MTS7 section 2.1).
	 *
	 * @param card               the card
	 * @param command            the command
	 * @param response           the response to the command, if it has already been sent, otherwise null
	 * @param getResponseCommand GET RESPONSE, with the Le to use, which is copied for each time it is sent
	 * @return the complete response: the payloads of all the parts, and the status word of the last part, which is success
	 * @throws IOException                       if the card cannot be reached
	 * @throws MalformedCardResponseException    if a response is shorter than a status word, which no card returns (a problem with the reader)
	 * @throws UnexpectedCardResponseException   if the card does not respond with success, keeps saying that there is more, or rejects a command with wrong
	 *                                           length (6700) although there are no other lengths to send it with: a short Le of 00, or the Le which the card
	 *                                           asked for (a problem on the card side)
	 * @throws InsufficientCardCommandsException if the card rejected the lengths of a command which it need not accept, and it was not sent again with other
	 *                                           lengths (a problem with the reader, which does not happen with the commands of this class)
	 */

	protected static byte[] transceiveAll(Mts7Exchange card, byte[] command, byte[] response, byte[] getResponseCommand)
			throws IOException, MalformedCardResponseException, UnexpectedCardResponseException, InsufficientCardCommandsException {
		byte[][] exchange = transceiveWithLengths(card, command, response);
		command = exchange[0];
		response = exchange[1];
		if (!isContinue(response)) {
			checkSuccess(command, response);
			return response;
		}

		ByteArrayOutputStream bout = new ByteArrayOutputStream();
		int count = 0;
		do {
			// save payload only
			bout.write(response, 0, response.length - 2);

			if (count++ >= MAX_GET_RESPONSE_COMMANDS) {
				// still more data
				throw new UnexpectedCardResponseException(command, response);
			}

			// a copy for each GET RESPONSE, as each is recorded
			exchange = transceiveWithLengths(card, getResponseCommand.clone(), null);
			command = exchange[0];
			response = exchange[1];
		} while (isContinue(response));

		checkSuccess(command, response);
		// i.e. including status code
		bout.write(response, 0, response.length);
		return bout.toByteArray();
	}

	/**
	 * Send a command, and send it again with other lengths for as long as the card asks for that: with a short Le if the card rejects an extended one, and with
	 * the exact Le if the card says which (6Cxx). A card which then rejects the Le which it asked for is to blame.
	 *
	 * @param card     the card
	 * @param command  the command
	 * @param response the response to the command, if it has already been sent, otherwise null
	 * @return the command as it was last sent, and the response to it
	 * @throws IOException                     if the card cannot be reached
	 * @throws MalformedCardResponseException  if there is no response (a problem with the reader)
	 * @throws UnexpectedCardResponseException if a response is shorter than a status word, or the card rejects the Le which it asked for (a problem on the card
	 *                                         side)
	 */

	protected static byte[][] transceiveWithLengths(Mts7Exchange card, byte[] command, byte[] response)
			throws IOException, MalformedCardResponseException, UnexpectedCardResponseException {
		if (response == null) {
			response = transceive(card, command);
		}
		// at most twice: from an extended to a short length, and then with the exact Le
		for (int i = 0; i < 2; i++) {
			byte[] again = getCommandAgain(command, response);
			if (again == null) {
				break;
			}
			boolean asked = (response[0] & 0xFF) == 0x6C;
			command = again;
			response = transceive(card, command);
			if (asked && response.length == 2 && ((response[0] & 0xFF) == 0x6C || isWrongLength(response))) {
				// the card got the Le which it asked for
				throw new UnexpectedCardResponseException(command, response);
			}
		}
		return new byte[][] { command, response };
	}

	/**
	 * Check that the card responded with success.
	 *
	 * @param command  the command
	 * @param response the complete response to it
	 * @throws UnexpectedCardResponseException   if not (a problem on the card side). That goes for wrong length (6700) too, if there are no other lengths to
	 *                                           send the command with (see {@linkplain #hasNoOtherLengths(byte[])})
	 * @throws InsufficientCardCommandsException if the card rejected the lengths of a command which it need not accept (6700), and there are other lengths to
	 *                                           send it with (a problem with the reader)
	 */

	protected static void checkSuccess(byte[] command, byte[] response) throws UnexpectedCardResponseException, InsufficientCardCommandsException {
		if (isSuccess(response)) {
			return;
		}
		if (isWrongLength(response) && !hasExampleLengths(command) && !hasNoOtherLengths(command)) {
			throw new InsufficientCardCommandsException("Command rejected with wrong length (6700), and not sent again with other lengths", command, response);
		}
		throw new UnexpectedCardResponseException(command, response);
	}

	/**
	 * Whether there are no other lengths to send a command with, if the card rejects it with wrong length (6700): it has a short Le of 00, which asks for all
	 * of the response, and which this library takes every card to accept, as extended length is what a card need not support (MTS7 section 3.1.4). A card which
	 * rejects that too cannot be read, and so is to blame.
	 *
	 * @param command the command
	 * @return true if the command has a short Le of 00
	 */

	protected static boolean hasNoOtherLengths(byte[] command) {
		return !isExtendedLength(command) && new CommandAPDU(command).getNe() == 256;
	}

	/**
	 * Whether a command has the lengths of an example in MTS7 which every card must accept, so that the card is to blame for rejecting them with wrong length
	 * (6700): select application with a short Le of 00 (section 4.1.1) or without Le (appendix A), and internal authenticate with a short Le of 00 (section
	 * 4.1.4). The examples of GET (NEXT) DATA and GET RESPONSE have an extended Le, which the card need not support (section 3.1.4), and there is no example of
	 * GET DATA of the application-related data.
	 *
	 * @param command the command
	 * @return true if the card must accept the lengths of the command
	 */

	protected static boolean hasExampleLengths(byte[] command) {
		if (isExtendedLength(command)) {
			return false;
		}
		CommandAPDU apdu = new CommandAPDU(command);
		int ins = command[1] & 0xFF;
		if (ins == 0xA4) {
			return apdu.getNe() == 256 || apdu.getNe() == 0;
		}
		if (ins == 0x88) {
			return apdu.getNe() == 256;
		}
		return false;
	}

	/**
	 * The command to send again, if the card asks for another Le: the exact Le (6Cxx, ISO/IEC 7816-4 section 5.6), or a short Le if the card rejects an
	 * extended length with wrong length (6700), as it need not support it (MTS7 section 3.1.4).
	 *
	 * @param command  the command
	 * @param response the response to it
	 * @return the command with another Le, or null if the card does not ask for it
	 */

	protected static byte[] getCommandAgain(byte[] command, byte[] response) {
		if (response.length != 2) {
			return null;
		}
		if ((response[0] & 0xFF) == 0x6C) {
			// 00 is 256
			return withNe(command, response[1] == 0 ? 256 : response[1] & 0xFF);
		}
		if (isWrongLength(response) && isExtendedLength(command)) {
			return withNe(command, 256);
		}
		return null;
	}

	protected static byte[] withNe(byte[] command, int ne) {
		CommandAPDU apdu = new CommandAPDU(command);
		return new CommandAPDU(apdu.getCLA(), apdu.getINS(), apdu.getP1(), apdu.getP2(), apdu.getData(), ne).getBytes();
	}

	/**
	 * An extended length has a zero byte where a short length has its Lc or Le (ISO/IEC 7816-4 section 5.1), except for a short Le of 00 at the end of the
	 * command.
	 *
	 * @param command the command
	 * @return true if the command has an extended length
	 */

	protected static boolean isExtendedLength(byte[] command) {
		return command.length > 5 && command[4] == 0x00;
	}

	/**
	 * Whether a select application response has the application-related data (6E), as such or in File Management Data (64). When in doubt, it has not, so that
	 * the reader rather retrieves it once too often.
	 * <p>
	 * The response is read as the verifier reads it: with padding ('00' or 'FF') before, between and after the data objects (ISO/IEC 7816-4 section 5.2.2), and
	 * up to the first data object which is malformed. Otherwise a card could make the reader think that the application-related data is there, so that it is
	 * not retrieved, and the reader blamed for that.
	 *
	 * @param selectApplicationResponse the response, with the status word
	 * @return true if the application-related data is there
	 */

	protected static boolean hasApplicationRelatedData(byte[] selectApplicationResponse) {
		LenientTlvPullParser pullParser = new LenientTlvPullParser(selectApplicationResponse, 0, selectApplicationResponse.length - 2);
		pullParser.setPaddingFF(true);

		do {
			int tag = pullParser.nextTag();
			if (tag == -1) {
				return false;
			}
			if (tag == APPLICATION_RELATED_DATA) {
				return true;
			}
			if (tag == FILE_MANAGEMENT_TEMPLATE) {
				LenientTlvPullParser fileManagementData = pullParser.parseTagLengthValuePayload();
				if (fileManagementData.skipTo(APPLICATION_RELATED_DATA)) {
					return true;
				}
			}
		} while (true);
	}

	/**
	 * Send a command to the card.
	 *
	 * @param card    the card
	 * @param command the command
	 * @return the response, which has at least a status word
	 * @throws IOException                     if the card cannot be reached
	 * @throws MalformedCardResponseException  if there is no response (a problem with the reader)
	 * @throws UnexpectedCardResponseException if the response is shorter than a status word (a problem on the card side)
	 */

	protected static byte[] transceive(Mts7Exchange card, byte[] command) throws IOException, MalformedCardResponseException, UnexpectedCardResponseException {
		byte[] response = card.transceive(command);
		checkResponse(command, response);
		return response;
	}

	/**
	 * Check that a response from the card has a status word. A response read from the card as it is (see {@linkplain Mts7Exchange#transceive(byte[])}) which is
	 * shorter than that came from the card, which a card which is not valid can send.
	 *
	 * @param command  the command
	 * @param response the response
	 * @throws MalformedCardResponseException  if there is no response (a problem with the reader)
	 * @throws UnexpectedCardResponseException if the response is shorter than a status word (a problem on the card side)
	 */

	protected static void checkResponse(byte[] command, byte[] response) throws MalformedCardResponseException, UnexpectedCardResponseException {
		if (response == null) {
			throw new MalformedCardResponseException("Response missing, without a status word");
		}
		if (response.length < 2) {
			throw new UnexpectedCardResponseException(command, response);
		}
	}

	protected byte[] createInternalAuthenticateCommand() {
		ByteArrayOutputStream bout = new ByteArrayOutputStream(128);
		bout.write(INTERNAL_AUTHENTICATE_COMMAND_PREFIX, 0, INTERNAL_AUTHENTICATE_COMMAND_PREFIX.length);

		byte[] payload = new byte[32];
		random.nextBytes(payload);

		bout.write(payload, 0, payload.length);
		bout.write(INTERNAL_AUTHENTICATE_COMMAND_POSTFIX, 0, INTERNAL_AUTHENTICATE_COMMAND_POSTFIX.length);

		return bout.toByteArray();
	}

	protected static boolean isContinue(byte[] response) {
		// with or without data in this part of the response
		return response.length >= 2 && (response[response.length - 2] & 0xFF) == 0x61;
	}

	protected static boolean isWrongLength(byte[] response) {
		return response.length == 2 && (response[0] & 0xFF) == 0x67 && response[1] == 0x00;
	}

	protected static boolean isSuccess(byte[] response) {
		return response.length >= 2 && (response[response.length - 2] & 0xFF) == 0x90 && (response[response.length - 1] & 0xFF) == 0x00;
	}
}

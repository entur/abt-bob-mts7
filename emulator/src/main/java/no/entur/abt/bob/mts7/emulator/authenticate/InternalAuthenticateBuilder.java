package no.entur.abt.bob.mts7.emulator.authenticate;

import no.entur.abt.bob.mts7.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources;

/**
 * Chooses what an emulated card does when it is asked to sign a challenge, among the implementations of {@linkplain InternalAuthenticate}: what a valid card does, or a sabotage. The last choice
 * counts. By default it signs it with its private key.
 * <p>
 * The handler is created by {@linkplain #build()}, from the resources of the card, and whatever goes wrong in creating it is thrown there.
 */

public class InternalAuthenticateBuilder {

	private enum Choice {
		SIGNING, RETRIED, EXACT_LE, CLONED, REPLAYED, EMPTY, WRONG_LENGTH, WRONG_LE, ALWAYS_WRONG_LE, INCOMPLETE, INCOMPLETE_ASKING_FOR_LE, ENDLESS, LOST, STATUS_WORD, WITHOUT_STATUS_WORD, RESPONSE, HANDLER
	}

	private final EmulatedMts7CardResources resources;

	private Choice choice = Choice.SIGNING;
	private int statusWord;
	private int endlessDataLength;
	private byte[] response;
	// the maximum number of bytes of data in each response, or null for the response as it is
	private Integer partLength;
	private InternalAuthenticate handler;

	public InternalAuthenticateBuilder(EmulatedMts7CardResources resources) {
		this.resources = resources;
	}

	/**
	 * Valid: the card signs the challenge with its private key.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder signing() {
		this.choice = Choice.SIGNING;
		return this;
	}

	/**
	 * Valid: the card asks for the Le of its signature to the first command, and then signs.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder retried() {
		this.choice = Choice.RETRIED;
		return this;
	}

	/**
	 * Valid: the card only signs when it is asked for exactly as many bytes as its signature has, and says which Le to ask with otherwise.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder exactLe() {
		this.choice = Choice.EXACT_LE;
		return this;
	}

	/**
	 * Cloned: the card signs with another private key than the one for the public key in its certificate.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder cloned() {
		this.choice = Choice.CLONED;
		return this;
	}

	/**
	 * Replay: the card answers every challenge with the signature of the first challenge which it got.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder replayed() {
		this.choice = Choice.REPLAYED;
		return this;
	}

	/**
	 * Sabotage: the card says that the command was successful, but returns no signature.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder empty() {
		this.choice = Choice.EMPTY;
		return this;
	}

	/**
	 * Sabotage: the card rejects every length.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder wrongLength() {
		this.choice = Choice.WRONG_LENGTH;
		return this;
	}

	/**
	 * Sabotage: the card asks for another Le, and then rejects that length.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder wrongLe() {
		this.choice = Choice.WRONG_LE;
		return this;
	}

	/**
	 * Sabotage: the card asks for another Le every time.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder alwaysWrongLe() {
		this.choice = Choice.ALWAYS_WRONG_LE;
		return this;
	}

	/**
	 * Sabotage: the card says that there is more, but never returns its signature.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder incomplete() {
		this.choice = Choice.INCOMPLETE;
		return this;
	}

	/**
	 * Sabotage: the card says that there is more, asks for another Le to GET RESPONSE, and then rejects that length.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder incompleteAskingForLe() {
		this.choice = Choice.INCOMPLETE_ASKING_FOR_LE;
		return this;
	}

	/**
	 * Sabotage: the card answers with nothing but that there is more, for as long as the reader asks.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder endless() {
		return endless(0);
	}

	/**
	 * Sabotage: the card answers with some data and that there is more, for as long as the reader asks.
	 *
	 * @param dataLength the number of bytes of data which the card returns each time
	 * @return this builder
	 */

	public InternalAuthenticateBuilder endless(int dataLength) {
		this.choice = Choice.ENDLESS;
		this.endlessDataLength = dataLength;
		return this;
	}

	/**
	 * Sabotage: the card does not respond.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder lost() {
		this.choice = Choice.LOST;
		return this;
	}

	/**
	 * Sabotage: the card answers with a status word, and nothing else, every time.
	 *
	 * @param statusWord the status word, for example 0x6A88 (referenced data not found)
	 * @return this builder
	 */

	public InternalAuthenticateBuilder statusWord(int statusWord) {
		this.choice = Choice.STATUS_WORD;
		this.statusWord = statusWord;
		return this;
	}

	/**
	 * The card answers with a response which is given, every time: whatever the other choices do not have.
	 *
	 * @param response the response APDU, with its status word
	 * @return this builder
	 */

	public InternalAuthenticateBuilder response(byte[] response) {
		this.choice = Choice.RESPONSE;
		this.response = response;
		return this;
	}

	/**
	 * Sabotage: the card answers with a single byte, which is too short to be a status word.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder withoutStatusWord() {
		this.choice = Choice.WITHOUT_STATUS_WORD;
		return this;
	}

	/**
	 * Valid: the card returns its response in parts, using response chaining (61xx and GET RESPONSE). This adds to the choice, whether it is made before or
	 * after.
	 *
	 * @param partLength the maximum number of bytes of data in each response
	 * @return this builder
	 */

	public InternalAuthenticateBuilder inParts(int partLength) {
		this.partLength = partLength;
		return this;
	}

	/**
	 * A handler of your own.
	 *
	 * @param handler the handler, which is for one card
	 * @return this builder
	 */

	public InternalAuthenticateBuilder handler(InternalAuthenticate handler) {
		this.choice = Choice.HANDLER;
		this.handler = handler;
		return this;
	}

	/**
	 * @return a new handler, as it was chosen
	 */

	public InternalAuthenticate build() {
		InternalAuthenticate chosen = create();
		if (partLength != null) {
			chosen = new InPartsInternalAuthenticate(chosen, partLength);
		}
		return chosen;
	}

	private InternalAuthenticate create() {
		switch (choice) {
		case SIGNING:
			return new SigningInternalAuthenticate(resources);
		case RETRIED:
			return new RetriedInternalAuthenticate(new SigningInternalAuthenticate(resources), resources.getSignatureLength());
		case EXACT_LE:
			return new ExactLeInternalAuthenticate(resources);
		case CLONED:
			return new ClonedInternalAuthenticate(resources);
		case REPLAYED:
			return new ReplayedInternalAuthenticate(resources);
		case EMPTY:
			return new EmptyInternalAuthenticate();
		case WRONG_LENGTH:
			return new WrongLengthInternalAuthenticate();
		case WRONG_LE:
			return new WrongLeInternalAuthenticate();
		case ALWAYS_WRONG_LE:
			return new AlwaysWrongLeInternalAuthenticate();
		case INCOMPLETE:
			return new IncompleteInternalAuthenticate();
		case INCOMPLETE_ASKING_FOR_LE:
			return new IncompleteAskingForLeInternalAuthenticate();
		case ENDLESS:
			return new EndlessInternalAuthenticate(endlessDataLength);
		case LOST:
			return new LostInternalAuthenticate();
		case STATUS_WORD:
			return new StatusWordInternalAuthenticate(statusWord);
		case WITHOUT_STATUS_WORD:
			return new WithoutStatusWordInternalAuthenticate();
		case RESPONSE:
			return new FixedInternalAuthenticate(response);
		case HANDLER:
			return handler;
		default:
			throw new IllegalStateException(choice.name());
		}
	}
}

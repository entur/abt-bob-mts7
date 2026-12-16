package no.entur.abt.bob.mts7.emulator.authenticate;

import java.util.function.Supplier;

import no.entur.abt.bob.mts7.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources;

/**
 * Chooses what an emulated card does when it is asked to sign a challenge, among the implementations of {@linkplain InternalAuthenticate}: what a valid card does, or a sabotage. The last choice
 * counts. By default it signs it with its private key.
 * <p>
 * The handler is created by {@linkplain #build()}, from the resources of the card, and whatever goes wrong in creating it is thrown there.
 */

public class InternalAuthenticateBuilder {

	private final EmulatedMts7CardResources resources;

	// creates the handler which was chosen last
	private Supplier<InternalAuthenticate> choice;
	// the maximum number of bytes of data in each response, or null for the response as it is
	private Integer partLength;

	public InternalAuthenticateBuilder(EmulatedMts7CardResources resources) {
		this.resources = resources;
		// by default, what a valid card does
		this.choice = () -> new SigningInternalAuthenticate(resources);
	}

	/**
	 * Valid: the card signs the challenge with its private key.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder signing() {
		this.choice = () -> new SigningInternalAuthenticate(resources);
		return this;
	}

	/**
	 * Valid: the card asks for the Le of its signature to the first command, and then signs.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder retried() {
		this.choice = () -> new RetriedInternalAuthenticate(new SigningInternalAuthenticate(resources), resources.getSignatureLength());
		return this;
	}

	/**
	 * Valid: the card only signs when it is asked for exactly as many bytes as its signature has, and says which Le to ask with otherwise.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder exactLe() {
		this.choice = () -> new ExactLeInternalAuthenticate(resources);
		return this;
	}

	/**
	 * Cloned: the card signs with another private key than the one for the public key in its certificate.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder cloned() {
		this.choice = () -> new ClonedInternalAuthenticate(resources);
		return this;
	}

	/**
	 * Replay: the card answers every challenge with the signature of the first challenge which it got.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder replayed() {
		this.choice = () -> new ReplayedInternalAuthenticate(resources);
		return this;
	}

	/**
	 * Sabotage: the card says that the command was successful, but returns no signature.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder empty() {
		this.choice = () -> new EmptyInternalAuthenticate();
		return this;
	}

	/**
	 * Sabotage: the card rejects every length.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder wrongLength() {
		this.choice = () -> new WrongLengthInternalAuthenticate();
		return this;
	}

	/**
	 * Sabotage: the card asks for another Le, and then rejects that length.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder wrongLe() {
		this.choice = () -> new WrongLeInternalAuthenticate();
		return this;
	}

	/**
	 * Sabotage: the card asks for another Le every time.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder alwaysWrongLe() {
		this.choice = () -> new AlwaysWrongLeInternalAuthenticate();
		return this;
	}

	/**
	 * Sabotage: the card says that there is more, but never returns its signature.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder incomplete() {
		this.choice = () -> new IncompleteInternalAuthenticate();
		return this;
	}

	/**
	 * Sabotage: the card says that there is more, asks for another Le to GET RESPONSE, and then rejects that length.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder incompleteAskingForLe() {
		this.choice = () -> new IncompleteAskingForLeInternalAuthenticate();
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
		this.choice = () -> new EndlessInternalAuthenticate(dataLength);
		return this;
	}

	/**
	 * Sabotage: the card does not respond.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder lost() {
		this.choice = () -> new LostInternalAuthenticate();
		return this;
	}

	/**
	 * Sabotage: the card answers with a status word, and nothing else, every time.
	 *
	 * @param statusWord the status word, for example 0x6A88 (referenced data not found)
	 * @return this builder
	 */

	public InternalAuthenticateBuilder statusWord(int statusWord) {
		this.choice = () -> new StatusWordInternalAuthenticate(statusWord);
		return this;
	}

	/**
	 * The card answers with a response which is given, every time: whatever the other choices do not have.
	 *
	 * @param response the response APDU, with its status word
	 * @return this builder
	 */

	public InternalAuthenticateBuilder response(byte[] response) {
		this.choice = () -> new FixedInternalAuthenticate(response);
		return this;
	}

	/**
	 * Sabotage: the card answers with a single byte, which is too short to be a status word.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder withoutStatusWord() {
		this.choice = () -> new WithoutStatusWordInternalAuthenticate();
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
		this.choice = () -> handler;
		return this;
	}

	/**
	 * @return a new handler, as it was chosen
	 */

	public InternalAuthenticate build() {
		InternalAuthenticate chosen = choice.get();
		if (partLength != null) {
			chosen = new InPartsInternalAuthenticate(chosen, partLength, resources.isLeAssumed());
		}
		return chosen;
	}
}

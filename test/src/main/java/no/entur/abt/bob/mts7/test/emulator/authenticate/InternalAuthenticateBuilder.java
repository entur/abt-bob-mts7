package no.entur.abt.bob.mts7.test.emulator.authenticate;

import java.util.function.Supplier;

import no.entur.abt.bob.mts7.test.emulator.InternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.Mts7CardResources;

/**
 * Chooses what an emulated card does when it is asked to sign a challenge, among the implementations of {@linkplain InternalAuthenticate}: what a valid card does, or a sabotage. The last choice
 * counts. By default it signs it with its private key.
 * <p>
 * The handler is created when the card is built, from the resources of the card, so that each card gets a handler of its own.
 */

public class InternalAuthenticateBuilder {

	private final Mts7CardResources resources;

	private Supplier<InternalAuthenticate> handler;

	public InternalAuthenticateBuilder(Mts7CardResources resources) {
		this.resources = resources;
		this.handler = () -> new SigningInternalAuthenticate(resources);
	}

	/**
	 * Valid: the card signs the challenge with its private key.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder signing() {
		this.handler = () -> new SigningInternalAuthenticate(resources);
		return this;
	}

	/**
	 * Valid: the card asks for another Le to the first command, and then signs.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder retried() {
		this.handler = () -> new RetriedInternalAuthenticate(new SigningInternalAuthenticate(resources));
		return this;
	}

	/**
	 * Cloned: the card signs with another private key than the one for the public key in its certificate.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder cloned() {
		this.handler = () -> new ClonedInternalAuthenticate(resources);
		return this;
	}

	/**
	 * Replay: the card answers every challenge with the signature of the first challenge which it got.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder replayed() {
		this.handler = () -> new ReplayedInternalAuthenticate(resources);
		return this;
	}

	/**
	 * Sabotage: the card says that the command was successful, but returns no signature.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder empty() {
		this.handler = () -> new EmptyInternalAuthenticate();
		return this;
	}

	/**
	 * Sabotage: the card rejects every length.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder wrongLength() {
		this.handler = () -> new WrongLengthInternalAuthenticate();
		return this;
	}

	/**
	 * Sabotage: the card asks for another Le, and then rejects that length.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder wrongLe() {
		this.handler = () -> new WrongLeInternalAuthenticate();
		return this;
	}

	/**
	 * Sabotage: the card asks for another Le every time.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder alwaysWrongLe() {
		this.handler = () -> new AlwaysWrongLeInternalAuthenticate();
		return this;
	}

	/**
	 * Sabotage: the card says that there is more, but never returns its signature.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder incomplete() {
		this.handler = () -> new IncompleteInternalAuthenticate();
		return this;
	}

	/**
	 * Sabotage: the card says that there is more, asks for another Le to GET RESPONSE, and then rejects that length.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder incompleteAskingForLe() {
		this.handler = () -> new IncompleteAskingForLeInternalAuthenticate();
		return this;
	}

	/**
	 * Sabotage: the card answers with nothing but that there is more, for as long as the reader asks.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder endless() {
		this.handler = () -> new EndlessInternalAuthenticate();
		return this;
	}

	/**
	 * Sabotage: the card does not respond.
	 *
	 * @return this builder
	 */

	public InternalAuthenticateBuilder lost() {
		this.handler = () -> new LostInternalAuthenticate();
		return this;
	}

	/**
	 * A handler of your own.
	 *
	 * @param handler the handler, which is for one card
	 * @return this builder
	 */

	public InternalAuthenticateBuilder handler(InternalAuthenticate handler) {
		this.handler = () -> handler;
		return this;
	}

	public InternalAuthenticate build() {
		return handler.get();
	}
}

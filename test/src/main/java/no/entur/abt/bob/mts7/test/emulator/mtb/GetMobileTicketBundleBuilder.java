package no.entur.abt.bob.mts7.test.emulator.mtb;

import java.util.function.Supplier;

import no.entur.abt.bob.mts7.test.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.Mts7CardResources;

/**
 * Chooses what an emulated card does when it is asked for its MTB, its certificate, among the implementations of {@linkplain GetMobileTicketBundle}: what a valid card does, or a sabotage. The last choice
 * counts, except that {@linkplain #changing(byte[])} adds to the choice before it. By default it returns it.
 * <p>
 * The handler is created when the card is built, from the resources of the card, so that each card gets a handler of its own.
 */

public class GetMobileTicketBundleBuilder {

	private final Mts7CardResources resources;

	private Supplier<GetMobileTicketBundle> handler;

	public GetMobileTicketBundleBuilder(Mts7CardResources resources) {
		this.resources = resources;
		this.handler = () -> new ValidGetMobileTicketBundle(resources);
	}

	/**
	 * Valid: the card returns its MTB, with response chaining if it does not fit in one response.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder valid() {
		this.handler = () -> new ValidGetMobileTicketBundle(resources);
		return this;
	}

	/**
	 * The card returns another MTB than its own, as a valid card returns its MTB: for example one which was changed after it was signed.
	 *
	 * @param mtb the CBOR encoded MTB to return
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder valid(byte[] mtb) {
		this.handler = () -> new ValidGetMobileTicketBundle(resources, mtb);
		return this;
	}

	/**
	 * Valid: the card rejects the length of the first command, and then returns its MTB.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder retried() {
		this.handler = () -> new RetriedGetMobileTicketBundle(new ValidGetMobileTicketBundle(resources));
		return this;
	}

	/**
	 * Sabotage: the card returns CBOR null as its MTB.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder nullBundle() {
		this.handler = () -> new NullGetMobileTicketBundle();
		return this;
	}

	/**
	 * Sabotage: the card rejects every length.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder wrongLength() {
		this.handler = () -> new WrongLengthGetMobileTicketBundle();
		return this;
	}

	/**
	 * Sabotage: the card asks for another Le, and then rejects that length.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder wrongLe() {
		this.handler = () -> new WrongLeGetMobileTicketBundle();
		return this;
	}

	/**
	 * Sabotage: the card returns the first part of its MTB and says that there is more, but never returns the rest.
	 *
	 * @param length the number of bytes of the MTB which the card returns
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder incomplete(int length) {
		this.handler = () -> new IncompleteGetMobileTicketBundle(resources.getMobileTicketBundle(), length);
		return this;
	}

	/**
	 * Sabotage: the card answers with nothing but that there is more, for as long as the reader asks.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder endless() {
		this.handler = () -> new EndlessGetMobileTicketBundle();
		return this;
	}

	/**
	 * Sabotage: the card does not respond.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder lost() {
		this.handler = () -> new LostGetMobileTicketBundle();
		return this;
	}

	/**
	 * Sabotage: the card returns a part of its MTB, with response chaining, and then stops responding.
	 *
	 * @param lostAt which GET RESPONSE the card first does not respond to, from one
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder lostInTheMiddle(int lostAt) {
		this.handler = () -> new LostInTheMiddleGetMobileTicketBundle(new ValidGetMobileTicketBundle(resources), lostAt);
		return this;
	}

	/**
	 * Sabotage: the card does what was chosen so far the first time it is read (by default it returns its MTB), and returns another MTB after that.
	 *
	 * @param later the CBOR encoded MTB which the card returns from the second read
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder changing(byte[] later) {
		Supplier<GetMobileTicketBundle> first = this.handler;
		this.handler = () -> new ChangingGetMobileTicketBundle(first.get(), new ValidGetMobileTicketBundle(resources, later));
		return this;
	}

	/**
	 * A handler of your own.
	 *
	 * @param handler the handler, which is for one card
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder handler(GetMobileTicketBundle handler) {
		this.handler = () -> handler;
		return this;
	}

	public GetMobileTicketBundle build() {
		return handler.get();
	}
}

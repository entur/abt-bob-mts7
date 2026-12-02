package no.entur.abt.bob.mts7.emulator.mtb;

import no.entur.abt.bob.mts7.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources;

/**
 * Chooses what an emulated card does when it is asked for its MTB, its certificate, among the implementations of {@linkplain GetMobileTicketBundle}: what a valid card does, or a sabotage. The last choice
 * counts, and {@linkplain #changing(byte[])} adds to it. By default it returns it.
 * <p>
 * The handler is created by {@linkplain #build()}, from the resources of the card, and whatever goes wrong in creating it is thrown there.
 */

public class GetMobileTicketBundleBuilder {

	private enum Choice {
		VALID, VALID_OF, RETRIED, NULL_BUNDLE, WRONG_LENGTH, WRONG_LE, INCOMPLETE, ENDLESS, LOST, LOST_IN_THE_MIDDLE, STATUS_WORD, WITHOUT_STATUS_WORD, RESPONSE, HANDLER
	}

	private final EmulatedMts7CardResources resources;

	private Choice choice = Choice.VALID;
	private byte[] mtb;
	private int length;
	private int lostAt;
	private int statusWord;
	private int endlessDataLength;
	private byte[] response;
	// the maximum number of bytes of data in each response, or null for the response as it is
	private Integer partLength;
	private GetMobileTicketBundle handler;
	// the MTB which the card returns from the second read, or null for what it returns the first time
	private byte[] later;

	public GetMobileTicketBundleBuilder(EmulatedMts7CardResources resources) {
		this.resources = resources;
	}

	/**
	 * Valid: the card returns its MTB, with response chaining if it does not fit in one response.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder valid() {
		this.choice = Choice.VALID;
		return this;
	}

	/**
	 * The card returns another MTB than its own, as a valid card returns its MTB: for example one which was changed after it was signed.
	 *
	 * @param mtb the CBOR encoded MTB to return
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder valid(byte[] mtb) {
		this.choice = Choice.VALID_OF;
		this.mtb = mtb;
		return this;
	}

	/**
	 * Valid: the card rejects the length of the first command, and then returns its MTB.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder retried() {
		this.choice = Choice.RETRIED;
		return this;
	}

	/**
	 * Sabotage: the card returns CBOR null as its MTB.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder nullBundle() {
		this.choice = Choice.NULL_BUNDLE;
		return this;
	}

	/**
	 * Sabotage: the card rejects every length.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder wrongLength() {
		this.choice = Choice.WRONG_LENGTH;
		return this;
	}

	/**
	 * Sabotage: the card asks for another Le, and then rejects that length.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder wrongLe() {
		this.choice = Choice.WRONG_LE;
		return this;
	}

	/**
	 * Sabotage: the card returns the first part of its MTB and says that there is more, but never returns the rest.
	 *
	 * @param length the number of bytes of the MTB which the card returns
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder incomplete(int length) {
		this.choice = Choice.INCOMPLETE;
		this.length = length;
		return this;
	}

	/**
	 * Sabotage: the card answers with nothing but that there is more, for as long as the reader asks.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder endless() {
		return endless(0);
	}

	/**
	 * Sabotage: the card answers with some data and that there is more, for as long as the reader asks.
	 *
	 * @param dataLength the number of bytes of data which the card returns each time
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder endless(int dataLength) {
		this.choice = Choice.ENDLESS;
		this.endlessDataLength = dataLength;
		return this;
	}

	/**
	 * Sabotage: the card does not respond.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder lost() {
		this.choice = Choice.LOST;
		return this;
	}

	/**
	 * Sabotage: the card returns a part of its MTB, with response chaining, and then stops responding.
	 *
	 * @param lostAt which GET RESPONSE the card first does not respond to, from one
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder lostInTheMiddle(int lostAt) {
		this.choice = Choice.LOST_IN_THE_MIDDLE;
		this.lostAt = lostAt;
		return this;
	}

	/**
	 * Sabotage: the card does what is chosen the first time it is read (by default it returns its MTB), and returns another MTB after that. This adds to
	 * the choice, whether it is made before or after.
	 *
	 * @param later the CBOR encoded MTB which the card returns from the second read
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder changing(byte[] later) {
		this.later = later;
		return this;
	}

	/**
	 * Sabotage: the card answers with a status word, and nothing else, every time.
	 *
	 * @param statusWord the status word, for example 0x6A88 (referenced data not found)
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder statusWord(int statusWord) {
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

	public GetMobileTicketBundleBuilder response(byte[] response) {
		this.choice = Choice.RESPONSE;
		this.response = response;
		return this;
	}

	/**
	 * Sabotage: the card answers with a single byte, which is too short to be a status word.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder withoutStatusWord() {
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

	public GetMobileTicketBundleBuilder inParts(int partLength) {
		this.partLength = partLength;
		return this;
	}

	/**
	 * A handler of your own.
	 *
	 * @param handler the handler, which is for one card
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder handler(GetMobileTicketBundle handler) {
		this.choice = Choice.HANDLER;
		this.handler = handler;
		return this;
	}

	/**
	 * @return a new handler, as it was chosen
	 */

	public GetMobileTicketBundle build() {
		GetMobileTicketBundle chosen = create();
		if (later != null) {
			chosen = new ChangingGetMobileTicketBundle(chosen, new ValidGetMobileTicketBundle(resources, later));
		}
		if (partLength != null) {
			chosen = new InPartsGetMobileTicketBundle(chosen, partLength);
		}
		return chosen;
	}

	private GetMobileTicketBundle create() {
		switch (choice) {
		case VALID:
			return new ValidGetMobileTicketBundle(resources);
		case VALID_OF:
			return new ValidGetMobileTicketBundle(resources, mtb);
		case RETRIED:
			return new RetriedGetMobileTicketBundle(new ValidGetMobileTicketBundle(resources));
		case NULL_BUNDLE:
			return new NullGetMobileTicketBundle();
		case WRONG_LENGTH:
			return new WrongLengthGetMobileTicketBundle();
		case WRONG_LE:
			return new WrongLeGetMobileTicketBundle();
		case INCOMPLETE:
			return new IncompleteGetMobileTicketBundle(resources.getMobileTicketBundle(), length);
		case ENDLESS:
			return new EndlessGetMobileTicketBundle(endlessDataLength);
		case LOST:
			return new LostGetMobileTicketBundle();
		case LOST_IN_THE_MIDDLE:
			return new LostInTheMiddleGetMobileTicketBundle(new ValidGetMobileTicketBundle(resources), lostAt);
		case STATUS_WORD:
			return new StatusWordGetMobileTicketBundle(statusWord);
		case WITHOUT_STATUS_WORD:
			return new WithoutStatusWordGetMobileTicketBundle();
		case RESPONSE:
			return new FixedGetMobileTicketBundle(response);
		case HANDLER:
			return handler;
		default:
			throw new IllegalStateException(choice.name());
		}
	}
}

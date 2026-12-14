package no.entur.abt.bob.mts7.emulator.mtb;

import java.util.function.Supplier;

import no.entur.abt.bob.mts7.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources;

/**
 * Chooses what an emulated card does when it is asked for its MTB, its certificate, among the implementations of {@linkplain GetMobileTicketBundle}: what a valid card does, or a sabotage. The last choice
 * counts, and {@linkplain #changing(byte[])} adds to it. By default it returns it.
 * <p>
 * The handler is created by {@linkplain #build()}, from the resources of the card, and whatever goes wrong in creating it is thrown there.
 */

public class GetMobileTicketBundleBuilder {

	private final EmulatedMts7CardResources resources;

	// creates the handler which was chosen last
	private Supplier<GetMobileTicketBundle> choice;
	// the maximum number of bytes of data in each response, or null for the response as it is
	private Integer partLength;
	// the MTB which the card returns from the second read, or null for what it returns the first time
	private byte[] later;

	public GetMobileTicketBundleBuilder(EmulatedMts7CardResources resources) {
		this.resources = resources;
		// by default, what a valid card does
		this.choice = () -> new ValidGetMobileTicketBundle(resources);
	}

	/**
	 * Valid: the card returns its MTB, with response chaining if it does not fit in one response.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder valid() {
		this.choice = () -> new ValidGetMobileTicketBundle(resources);
		return this;
	}

	/**
	 * The card returns another MTB than its own, as a valid card returns its MTB: for example one which was changed after it was signed.
	 *
	 * @param mtb the CBOR encoded MTB to return
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder valid(byte[] mtb) {
		this.choice = () -> new ValidGetMobileTicketBundle(resources, mtb);
		return this;
	}

	/**
	 * Valid: the card rejects the length of the first command, and then returns its MTB.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder retried() {
		this.choice = () -> new RetriedGetMobileTicketBundle(new ValidGetMobileTicketBundle(resources));
		return this;
	}

	/**
	 * Sabotage: the card returns CBOR null as its MTB.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder nullBundle() {
		this.choice = () -> new NullGetMobileTicketBundle();
		return this;
	}

	/**
	 * Sabotage: the card rejects every length.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder wrongLength() {
		this.choice = () -> new WrongLengthGetMobileTicketBundle();
		return this;
	}

	/**
	 * Sabotage: the card asks for another Le, and then rejects that length.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder wrongLe() {
		this.choice = () -> new WrongLeGetMobileTicketBundle();
		return this;
	}

	/**
	 * Sabotage: the card returns the first part of its MTB and says that there is more, but never returns the rest.
	 *
	 * @param length the number of bytes of the MTB which the card returns
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder incomplete(int length) {
		this.choice = () -> new IncompleteGetMobileTicketBundle(resources.getMobileTicketBundle(), length);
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
		this.choice = () -> new EndlessGetMobileTicketBundle(dataLength);
		return this;
	}

	/**
	 * Sabotage: the card does not respond.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder lost() {
		this.choice = () -> new LostGetMobileTicketBundle();
		return this;
	}

	/**
	 * Sabotage: the card returns a part of its MTB, with response chaining, and then stops responding.
	 * <p>
	 * The card must have more to return when it stops, so its MTB must take at least that many GET RESPONSE commands: let it return less in each response
	 * ({@linkplain #inParts(int)}, or a maximum response length without extended length). A card which has returned everything before then throws
	 * {@linkplain IllegalStateException}, instead of being a valid card.
	 *
	 * @param lostAt which GET RESPONSE the card first does not respond to, from one
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder lostInTheMiddle(int lostAt) {
		this.choice = () -> {
			// in parts, if that is chosen too, before the card is lost: it is lost at a GET RESPONSE which the reader sends
			GetMobileTicketBundle valid = new ValidGetMobileTicketBundle(resources);
			if (partLength != null) {
				valid = new InPartsGetMobileTicketBundle(valid, partLength, resources.isRemainingLength());
			}
			return new LostInTheMiddleGetMobileTicketBundle(valid, lostAt);
		};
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
		this.choice = () -> new StatusWordGetMobileTicketBundle(statusWord);
		return this;
	}

	/**
	 * The card answers with a response which is given, every time: whatever the other choices do not have.
	 *
	 * @param response the response APDU, with its status word
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder response(byte[] response) {
		this.choice = () -> new FixedGetMobileTicketBundle(response);
		return this;
	}

	/**
	 * Sabotage: the card answers with a single byte, which is too short to be a status word.
	 *
	 * @return this builder
	 */

	public GetMobileTicketBundleBuilder withoutStatusWord() {
		this.choice = () -> new WithoutStatusWordGetMobileTicketBundle();
		return this;
	}

	/**
	 * Valid: the card returns its response in parts, using response chaining (61xx and GET RESPONSE), or 61 00 for a card which does not say how many bytes
	 * are left ({@linkplain EmulatedMts7CardResources.Builder#withRemainingLength(boolean)}). This adds to the choice, whether it is made before or after.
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
		this.choice = () -> handler;
		return this;
	}

	/**
	 * @return a new handler, as it was chosen
	 */

	public GetMobileTicketBundle build() {
		GetMobileTicketBundle chosen = choice.get();
		// a card which is lost in the middle has its parts already
		boolean inParts = partLength != null && !(chosen instanceof LostInTheMiddleGetMobileTicketBundle);
		if (later != null) {
			GetMobileTicketBundle laterChosen = new ValidGetMobileTicketBundle(resources, later);
			if (partLength != null && !inParts) {
				laterChosen = new InPartsGetMobileTicketBundle(laterChosen, partLength, resources.isRemainingLength());
			}
			chosen = new ChangingGetMobileTicketBundle(chosen, laterChosen);
		}
		if (inParts) {
			chosen = new InPartsGetMobileTicketBundle(chosen, partLength, resources.isRemainingLength());
		}
		return chosen;
	}
}

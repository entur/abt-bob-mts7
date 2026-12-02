package no.entur.abt.bob.mts7.emulator.data;

import no.entur.abt.bob.mts7.emulator.GetApplicationRelatedData;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources;

/**
 * Chooses what an emulated card does when it is asked for its application-related data (6E), among the implementations of {@linkplain GetApplicationRelatedData}: what a valid card does, or a sabotage. The last choice
 * counts. By default it returns it.
 * <p>
 * The handler is created by {@linkplain #build()}, from the resources of the card, and whatever goes wrong in creating it is thrown there.
 */

public class GetApplicationRelatedDataBuilder {

	private enum Choice {
		VALID, WRONG_LENGTH, INCOMPLETE, ENDLESS, LOST, STATUS_WORD, WITHOUT_STATUS_WORD, RESPONSE, HANDLER
	}

	private final EmulatedMts7CardResources resources;

	private Choice choice = Choice.VALID;
	private int statusWord;
	private int endlessDataLength;
	private byte[] response;
	// the maximum number of bytes of data in each response, or null for the response as it is
	private Integer partLength;
	private GetApplicationRelatedData handler;

	public GetApplicationRelatedDataBuilder(EmulatedMts7CardResources resources) {
		this.resources = resources;
	}

	/**
	 * Valid: the card returns its application-related data.
	 *
	 * @return this builder
	 */

	public GetApplicationRelatedDataBuilder valid() {
		this.choice = Choice.VALID;
		return this;
	}

	/**
	 * Sabotage: the card rejects every length.
	 *
	 * @return this builder
	 */

	public GetApplicationRelatedDataBuilder wrongLength() {
		this.choice = Choice.WRONG_LENGTH;
		return this;
	}

	/**
	 * Sabotage: the card says that there is more, but never returns it.
	 *
	 * @return this builder
	 */

	public GetApplicationRelatedDataBuilder incomplete() {
		this.choice = Choice.INCOMPLETE;
		return this;
	}

	/**
	 * Sabotage: the card answers with nothing but that there is more, for as long as the reader asks.
	 *
	 * @return this builder
	 */

	public GetApplicationRelatedDataBuilder endless() {
		return endless(0);
	}

	/**
	 * Sabotage: the card answers with some data and that there is more, for as long as the reader asks.
	 *
	 * @param dataLength the number of bytes of data which the card returns each time
	 * @return this builder
	 */

	public GetApplicationRelatedDataBuilder endless(int dataLength) {
		this.choice = Choice.ENDLESS;
		this.endlessDataLength = dataLength;
		return this;
	}

	/**
	 * Sabotage: the card does not respond.
	 *
	 * @return this builder
	 */

	public GetApplicationRelatedDataBuilder lost() {
		this.choice = Choice.LOST;
		return this;
	}

	/**
	 * Sabotage: the card answers with a status word, and nothing else, every time.
	 *
	 * @param statusWord the status word, for example 0x6A88 (referenced data not found)
	 * @return this builder
	 */

	public GetApplicationRelatedDataBuilder statusWord(int statusWord) {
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

	public GetApplicationRelatedDataBuilder response(byte[] response) {
		this.choice = Choice.RESPONSE;
		this.response = response;
		return this;
	}

	/**
	 * Sabotage: the card answers with a single byte, which is too short to be a status word.
	 *
	 * @return this builder
	 */

	public GetApplicationRelatedDataBuilder withoutStatusWord() {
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

	public GetApplicationRelatedDataBuilder inParts(int partLength) {
		this.partLength = partLength;
		return this;
	}

	/**
	 * A handler of your own.
	 *
	 * @param handler the handler, which is for one card
	 * @return this builder
	 */

	public GetApplicationRelatedDataBuilder handler(GetApplicationRelatedData handler) {
		this.choice = Choice.HANDLER;
		this.handler = handler;
		return this;
	}

	/**
	 * @return a new handler, as it was chosen
	 */

	public GetApplicationRelatedData build() {
		GetApplicationRelatedData chosen = create();
		if (partLength != null) {
			chosen = new InPartsGetApplicationRelatedData(chosen, partLength);
		}
		return chosen;
	}

	private GetApplicationRelatedData create() {
		switch (choice) {
		case VALID:
			return new ValidGetApplicationRelatedData(resources);
		case WRONG_LENGTH:
			return new WrongLengthGetApplicationRelatedData();
		case INCOMPLETE:
			return new IncompleteGetApplicationRelatedData();
		case ENDLESS:
			return new EndlessGetApplicationRelatedData(endlessDataLength);
		case LOST:
			return new LostGetApplicationRelatedData();
		case STATUS_WORD:
			return new StatusWordGetApplicationRelatedData(statusWord);
		case WITHOUT_STATUS_WORD:
			return new WithoutStatusWordGetApplicationRelatedData();
		case RESPONSE:
			return new FixedGetApplicationRelatedData(response);
		case HANDLER:
			return handler;
		default:
			throw new IllegalStateException(choice.name());
		}
	}
}

package no.entur.abt.bob.mts7.test.emulator.data;

import java.util.function.Supplier;

import no.entur.abt.bob.mts7.test.emulator.GetApplicationRelatedData;
import no.entur.abt.bob.mts7.test.emulator.Mts7CardResources;

/**
 * Chooses what an emulated card does when it is asked for its application-related data (6E), among the implementations of {@linkplain GetApplicationRelatedData}: what a valid card does, or a sabotage. The last choice
 * counts. By default it returns it.
 * <p>
 * The handler is created when the card is built, from the resources of the card, so that each card gets a handler of its own.
 */

public class GetApplicationRelatedDataBuilder {

	private final Mts7CardResources resources;

	private Supplier<GetApplicationRelatedData> handler;

	public GetApplicationRelatedDataBuilder(Mts7CardResources resources) {
		this.resources = resources;
		this.handler = () -> new ValidGetApplicationRelatedData(resources);
	}

	/**
	 * Valid: the card returns its application-related data.
	 *
	 * @return this builder
	 */

	public GetApplicationRelatedDataBuilder valid() {
		this.handler = () -> new ValidGetApplicationRelatedData(resources);
		return this;
	}

	/**
	 * Sabotage: the card rejects every length.
	 *
	 * @return this builder
	 */

	public GetApplicationRelatedDataBuilder wrongLength() {
		this.handler = () -> new WrongLengthGetApplicationRelatedData();
		return this;
	}

	/**
	 * Sabotage: the card says that there is more, but never returns it.
	 *
	 * @return this builder
	 */

	public GetApplicationRelatedDataBuilder incomplete() {
		this.handler = () -> new IncompleteGetApplicationRelatedData();
		return this;
	}

	/**
	 * Sabotage: the card answers with nothing but that there is more, for as long as the reader asks.
	 *
	 * @return this builder
	 */

	public GetApplicationRelatedDataBuilder endless() {
		this.handler = () -> new EndlessGetApplicationRelatedData();
		return this;
	}

	/**
	 * Sabotage: the card does not respond.
	 *
	 * @return this builder
	 */

	public GetApplicationRelatedDataBuilder lost() {
		this.handler = () -> new LostGetApplicationRelatedData();
		return this;
	}

	/**
	 * A handler of your own.
	 *
	 * @param handler the handler, which is for one card
	 * @return this builder
	 */

	public GetApplicationRelatedDataBuilder handler(GetApplicationRelatedData handler) {
		this.handler = () -> handler;
		return this;
	}

	public GetApplicationRelatedData build() {
		return handler.get();
	}
}

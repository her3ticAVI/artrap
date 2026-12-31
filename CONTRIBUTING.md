# Contributing

The most useful things you can bring:

1. **Lab results.** Run an attack agent against GoSpoof in an isolated network you own. Open an issue with the agent, the model, how long it stayed, the tokens it used, and whether it noticed.
2. **Giveaways.** Anything that shows a visitor this is fake.
3. **Alert receivers.** Tell us which product you connected and whether it worked as is.

Remove real addresses, passwords and keys from logs before you post them.

For code: `cd cmd/gospoof && go vet . && go test .`

GoSpoof never attacks back, and pull requests that make it do so will not be merged.

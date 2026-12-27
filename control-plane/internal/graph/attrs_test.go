package graph

import "testing"

func TestCloneAttrsDeepCopiesNestedSlicesAndMaps(t *testing.T) {
	tags := []any{"jwt", "api"}
	nested := map[string]any{"inner": []string{"a", "b"}}
	attrs := map[string]any{"tags": tags, "loc": nested}

	var g Graph // zero value (not New()) — must never panic on nil maps
	g.AddNode(Node{ID: "n1", Kind: KindHost, Attrs: attrs})
	g.AddEdge(Edge{Src: "n1", Dst: "n2", Relation: "routes_to", Attrs: attrs})

	// Mutate caller's nested structures AFTER AddNode/AddEdge.
	tags[0] = "MUTATED"
	nested["inner"].([]string)[0] = "MUTATED"

	got, ok := g.Node("n1")
	if !ok {
		t.Fatal("node not found")
	}
	if got.Tags()[0] != "jwt" {
		t.Fatalf("stored tags slice aliased caller slice: %v", got.Tags())
	}
	loc := got.Attrs["loc"].(map[string]any)
	if loc["inner"].([]string)[0] != "a" {
		t.Fatalf("stored nested map aliased caller map: %v", loc)
	}

	// Mutate values returned by getters -> must not affect graph either.
	got.Attrs["loc"].(map[string]any)["inner"].([]string)[0] = "MUTATED2"
	got2, _ := g.Node("n1")
	if got2.Attrs["loc"].(map[string]any)["inner"].([]string)[0] != "a" {
		t.Fatal("returned Attrs shares nested backing store with graph")
	}
}

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func createIntentDedupAsset(t *testing.T, d *db.DB, taskID int64, label string) int64 {
	t.Helper()
	assetID, err := d.Assets().UpsertRootDomain(db.UpsertRootDomainReq{
		Domain: fmt.Sprintf("dedup-%s-%d.invalid", label, taskID),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Assets().DeleteByIDs([]int64{assetID}) })
	return assetID
}

func TestAddIntentRejectsActiveAndConcludedDuplicates(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask("intent dedup", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	toolSet := NewToolSet(store, "planner")
	ctx := context.Background()
	assetID := createIntentDedupAsset(t, d, task.ID, "active")
	assetIDs := []json.RawMessage{json.RawMessage(strconv.FormatInt(assetID, 10))}

	firstID, err := toolSet.addOneIntent(ctx, intentItem{
		Summary:  "probe admin login at http://target/admin/login",
		AssetIDs: assetIDs,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = toolSet.addOneIntent(ctx, intentItem{
		Summary:  "probe admin login at http://target/admin/login",
		AssetIDs: assetIDs,
	})
	if err == nil || !strings.Contains(err.Error(), "重复意图") {
		t.Fatalf("active duplicate was accepted: %v", err)
	}

	_, err = toolSet.addOneIntent(ctx, intentItem{
		Summary:  "probe admin login at http://target/admin/login using cookie auth",
		AssetIDs: assetIDs,
	})
	if err == nil || !strings.Contains(err.Error(), "重复意图") {
		t.Fatalf("reworded active duplicate was accepted: %v", err)
	}

	if err := store.SetIntentState(firstID, "done"); err != nil {
		t.Fatal(err)
	}
	_, err = toolSet.addOneIntent(ctx, intentItem{
		Summary:  "probe admin login at http://target/admin/login",
		AssetIDs: assetIDs,
	})
	if err == nil || !strings.Contains(err.Error(), "原样重派") {
		t.Fatalf("concluded duplicate was accepted: %v", err)
	}
}

func TestAddIntentAllowsDistinctContinuationAndChainStep(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask("intent continuation", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	toolSet := NewToolSet(store, "planner")
	ctx := context.Background()
	assetID := createIntentDedupAsset(t, d, task.ID, "continue")
	assetIDs := []json.RawMessage{json.RawMessage(strconv.FormatInt(assetID, 10))}

	firstID, err := toolSet.addOneIntent(ctx, intentItem{
		Summary:  "enumerate upload endpoints and client-side validation",
		AssetIDs: assetIDs,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(firstID, "exhausted"); err != nil {
		t.Fatal(err)
	}
	origin, err := store.OriginFactID()
	if err != nil || origin <= 0 {
		t.Fatalf("origin fact: %d, %v", origin, err)
	}

	continuationID, err := toolSet.addOneIntent(ctx, intentItem{
		Summary:   "continue upload review after trace step 4: test extension and content-type bypasses",
		AssetIDs:  assetIDs,
		ParentIDs: []json.RawMessage{json.RawMessage(strconv.FormatInt(origin, 10))},
	})
	if err != nil {
		t.Fatalf("distinct continuation rejected: %v", err)
	}
	if continuationID == firstID {
		t.Fatalf("continuation reused id %d", continuationID)
	}

	chainID, err := toolSet.addOneIntent(ctx, intentItem{
		Summary:  "combine hidden API from JS bundle with IDOR to read uploaded file metadata",
		AssetIDs: assetIDs,
	})
	if err != nil {
		t.Fatalf("distinct chain intent rejected: %v", err)
	}
	if chainID == firstID || chainID == continuationID {
		t.Fatalf("chain intent reused id %d", chainID)
	}

	intents, err := store.ListByKind(db.KindIntent, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 3 {
		t.Fatalf("intents = %d, want 3", len(intents))
	}
}

func TestAddIntentAllowsSameTechniqueOnDifferentAsset(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask("intent dedup assets", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	toolSet := NewToolSet(store, "planner")
	ctx := context.Background()
	firstAssetID := createIntentDedupAsset(t, d, task.ID, "same-a")
	secondAssetID := createIntentDedupAsset(t, d, task.ID, "same-b")

	firstID, err := toolSet.addOneIntent(ctx, intentItem{
		Summary:  "test upload bypass",
		AssetIDs: []json.RawMessage{json.RawMessage(strconv.FormatInt(firstAssetID, 10))},
	})
	if err != nil {
		t.Fatal(err)
	}
	secondID, err := toolSet.addOneIntent(ctx, intentItem{
		Summary:  "test upload bypass",
		AssetIDs: []json.RawMessage{json.RawMessage(strconv.FormatInt(secondAssetID, 10))},
	})
	if err != nil {
		t.Fatalf("same technique on a different asset was rejected: %v", err)
	}
	if secondID == firstID {
		t.Fatalf("different asset intent reused id %d", secondID)
	}
}

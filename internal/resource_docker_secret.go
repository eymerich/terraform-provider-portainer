package internal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"golang.org/x/crypto/pbkdf2"
)

func resourceDockerSecret() *schema.Resource {
	return &schema.Resource{
		Create: resourceDockerSecretCreate,
		Read:   resourceDockerSecretRead,
		Delete: resourceDockerSecretDelete,
		Update: resourceDockerSecretUpdate,
		CustomizeDiff: func(ctx context.Context, diff *schema.ResourceDiff, meta interface{}) error {
			if diff.HasChange("data") {
				client := meta.(*APIClient)
				data := diff.Get("data").(string)
				dataHash := generateDataHash(data, client)
				diff.SetNew("data_hash", dataHash)
			}
			return nil
		},
		Importer: &schema.ResourceImporter{
			State: func(d *schema.ResourceData, meta interface{}) ([]*schema.ResourceData, error) {
				importID := d.Id()
				parts := strings.Split(importID, "-")
				if len(parts) != 3 {
					return nil, fmt.Errorf("invalid import ID format. Expected '<endpoint_id>-<secret_id>-<data_hash>'")
				}

				endpointID, err := strconv.Atoi(parts[0])
				if err != nil {
					return nil, fmt.Errorf("invalid endpoint_id: %v", err)
				}

				secretID := parts[1]
				dataHash := parts[2]

				if err := d.Set("endpoint_id", endpointID); err != nil {
					return nil, err
				}
				if err := d.Set("data_hash", dataHash); err != nil {
					return nil, err
				}
				d.SetId(secretID)
				return []*schema.ResourceData{d}, nil
			},
		},
		Schema: map[string]*schema.Schema{
			"endpoint_id": {Type: schema.TypeInt, Required: true},
			"name":        {Type: schema.TypeString, Required: true},
			"data": {
				Type:      schema.TypeString,
				Required:  true,
				Sensitive: true,
				DiffSuppressFunc: func(k, old, new string, d *schema.ResourceData) bool {
					// Only suppress data diffs if resource already exists (has ID)
					// Allow data to be set during creation
					// Current diff will be checked by read
					return d.Id() != ""
				},
			},
			"data_hash": {Type: schema.TypeString, Computed: true, ForceNew: true},
			"labels": {
				Type:     schema.TypeMap,
				Optional: true,
				Elem:     &schema.Schema{Type: schema.TypeString},
				DiffSuppressFunc: func(k, old, new string, d *schema.ResourceData) bool {
					// Suppress diffs for the terraform.data_hash label only
					return k == "labels.terraform.data_hash"
				},
			},
			"driver": {
				Type:     schema.TypeMap,
				Optional: true,
				Elem:     &schema.Schema{Type: schema.TypeString},
			},
			"templating": {
				Type:     schema.TypeMap,
				Optional: true,
				Elem:     &schema.Schema{Type: schema.TypeString},
			},
		},
	}
}

func findExistingDockerSecretByName(client *APIClient, endpointID int, name string) (string, error) {
	path := fmt.Sprintf("/endpoints/%d/docker/secrets", endpointID)
	resp, err := client.DoRequest(http.MethodGet, path, nil, nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("failed to list secrets: %s", string(body))
	}

	var secrets []map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&secrets); err != nil {
		return "", err
	}

	for _, s := range secrets {
		if s["Spec"] != nil {
			spec := s["Spec"].(map[string]interface{})
			if spec["Name"] == name {
				if id, ok := s["ID"].(string); ok {
					return id, nil
				}
			}
		}
	}
	return "", nil
}

func generateDataHash(data string, client *APIClient) string {
	// Use PBKDF2 with provider configuration
	salt := []byte(client.PBKDF2Salt)
	dk := pbkdf2.Key([]byte(data), salt, client.PBKDF2Iterations, 32, sha256.New)
	return hex.EncodeToString(dk)
}

func buildSecretPayload(d *schema.ResourceData, client *APIClient) map[string]interface{} {
	data := d.Get("data").(string)
	dataHash := generateDataHash(data, client)

	// Set the computed data_hash field
	d.Set("data_hash", dataHash)

	// Get existing labels or create new map
	labels := make(map[string]interface{})
	if v, ok := d.GetOk("labels"); ok {
		labels = v.(map[string]interface{})
	}

	// Add terraform data hash label
	labels["terraform.data_hash"] = dataHash

	payload := map[string]interface{}{
		"Name":   d.Get("name").(string),
		"Data":   d.Get("data").(string),
		"Labels": labels,
	}

	if v, ok := d.GetOk("driver"); ok {
		driver := v.(map[string]interface{})
		payload["Driver"] = map[string]interface{}{
			"Name":    driver["name"],
			"Options": driver,
		}
	}

	if v, ok := d.GetOk("templating"); ok {
		templating := v.(map[string]interface{})
		payload["Templating"] = map[string]interface{}{
			"Name":    templating["name"],
			"Options": templating,
		}
	}

	return payload
}

func resourceDockerSecretCreate(d *schema.ResourceData, meta interface{}) error {
	client := meta.(*APIClient)
	endpointID := d.Get("endpoint_id").(int)
	name := d.Get("name").(string)

	if existingID, err := findExistingDockerSecretByName(client, endpointID, name); err != nil {
		return fmt.Errorf("failed to check for existing secret: %w", err)
	} else if existingID != "" {
		d.SetId(existingID)
		return resourceDockerSecretUpdate(d, meta)
	}

	payload := buildSecretPayload(d, client)

	var response struct {
		ID string `json:"Id"`
	}

	path := fmt.Sprintf("/endpoints/%d/docker/secrets/create", endpointID)
	resp, err := client.DoRequest(http.MethodPost, path, nil, payload)
	if err != nil {
		return fmt.Errorf("failed to create docker secret: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 && resp.StatusCode != 201 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("failed to create docker secret: %s", string(body))
	}

	if err := json.NewDecoder(resp.Body).Decode(&response); err != nil {
		return err
	}

	d.SetId(response.ID)
	return nil
}

func resourceDockerSecretRead(d *schema.ResourceData, meta interface{}) error {
	client := meta.(*APIClient)
	endpointID := d.Get("endpoint_id").(int)
	id := d.Id()

	path := fmt.Sprintf("/endpoints/%d/docker/secrets/%s", endpointID, id)
	resp, err := client.DoRequest(http.MethodGet, path, nil, nil)
	if err != nil {
		return fmt.Errorf("failed to read docker secret: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == 404 {
		d.SetId("")
		return nil
	} else if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("failed to read docker secret: %s", string(body))
	}

	var result struct {
		Spec struct {
			Name       string                 `json:"Name"`
			Labels     map[string]string      `json:"Labels"`
			Driver     map[string]interface{} `json:"Driver"`
			Templating map[string]interface{} `json:"Templating"`
		} `json:"Spec"`
		Version struct {
			Index int `json:"Index"`
		} `json:"Version"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return err
	}

	d.Set("name", result.Spec.Name)
	d.Set("driver", result.Spec.Driver)
	d.Set("templating", result.Spec.Templating)

	// Filter out internal terraform labels from user labels
	userLabels := make(map[string]string)
	var storedDataHash string
	if result.Spec.Labels != nil {
		for k, v := range result.Spec.Labels {
			if k == "terraform.data_hash" {
				storedDataHash = v
			} else {
				userLabels[k] = v
			}
		}
	}

	d.Set("labels", userLabels)

	// Compare current data hash with stored hash and update if different
	if currentData, ok := d.GetOk("data"); ok {
		currentDataHash := generateDataHash(currentData.(string), client)
		if storedDataHash != "" && currentDataHash != storedDataHash {
			// Data has changed, update the hash to trigger ForceNew
			d.Set("data_hash", currentDataHash)
		} else if storedDataHash != "" {
			// Data hasn't changed, keep the stored hash
			d.Set("data_hash", storedDataHash)
		}
	} else if storedDataHash != "" {
		d.Set("data_hash", storedDataHash)
	}

	return nil
}

func resourceDockerSecretUpdate(d *schema.ResourceData, meta interface{}) error {
	client := meta.(*APIClient)
	endpointID := d.Get("endpoint_id").(int)
	id := d.Id()

	payload := buildSecretPayload(d, client)

	path := fmt.Sprintf("/endpoints/%d/docker/secrets/%s/update", endpointID, id)
	resp, err := client.DoRequest(http.MethodPost, path, nil, payload)
	if err != nil {
		return fmt.Errorf("failed to update docker secret: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("failed to update docker secret: %s", string(body))
	}

	return resourceDockerSecretRead(d, meta)
}

func resourceDockerSecretDelete(d *schema.ResourceData, meta interface{}) error {
	client := meta.(*APIClient)
	endpointID := d.Get("endpoint_id").(int)
	id := d.Id()

	path := fmt.Sprintf("/endpoints/%d/docker/secrets/%s", endpointID, id)
	resp, err := client.DoRequest(http.MethodDelete, path, nil, nil)
	if err != nil {
		return fmt.Errorf("failed to delete docker secret: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 204 && resp.StatusCode != 200 && resp.StatusCode != 404 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("failed to delete docker secret: %s", string(body))
	}

	d.SetId("")
	return nil
}

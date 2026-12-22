package export

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"time"

	"github.com/synt0x-lab/vulnatrix/internal/finding"
)

// sysreptor writes one template file per finding. The fields are the
// predefined finding fields of SysReptor. SysReptor
// shows a risk level for a CVSS vector, so the typical one is optional.
func sysreptor(d finding.Dataset, o Options) ([]byte, error) {
	when, err := time.Parse(time.RFC3339, d.GeneratedAt)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for _, f := range d.Findings {
		id := uuid("finding/" + f.ID)
		status := "in-progress"
		if f.Review.Status == finding.Approved {
			status = "finished"
		}
		fields := map[string]any{
			"title": f.Title, "summary": f.Summary, "description": f.Description,
			"impact": f.Impact, "recommendation": f.Remediation, "references": urls(f),
		}
		if o.TypicalCVSS && f.TypicalCVSS != nil {
			fields["cvss"] = f.TypicalCVSS.Vector
		}
		data, err := encodeJSON(map[string]any{
			"format": "templates/v2",
			"id":     id,
			"tags":   tags(f),
			"images": []any{},
			"translations": []any{map[string]any{
				"is_main":  true,
				"language": "en-US",
				"status":   status,
				"data":     fields,
			}},
		})
		if err != nil {
			return nil, err
		}
		if err := tw.WriteHeader(&tar.Header{Name: id + ".json", Mode: 0o644, Size: int64(len(data)), ModTime: when}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	err = zw.Close()
	return b.Bytes(), err
}

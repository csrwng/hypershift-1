package v1beta1

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	configv1alpha1 "github.com/openshift/api/config/v1alpha1"
)

// upstreamCopies pairs each type that hack/ocp-api-gen copies from openshift/api
// with its upstream original. Add a line here for every root listed in
// hack/ocp-api-gen/types.yaml.
//
// Importing the upstream packages here is also what keeps them in api/vendor,
// where hack/ocp-api-gen reads them: once a type is copied nothing else in this
// module imports its package, and go mod vendor drops packages nothing imports.
var upstreamCopies = []struct {
	name            string
	local, upstream reflect.Type
}{
	{name: "PKISpec", local: reflect.TypeFor[PKISpec](), upstream: reflect.TypeFor[configv1alpha1.PKISpec]()},
}

// TestUpstreamCopiesSerializeLikeUpstream checks that each copy has the fields,
// field types and JSON tags of its upstream original, so that the two encode
// to the same JSON. HyperShift changes to a copy may alter documentation and
// validation, not the serialized form.
//
// It does not compare comments or markers: the test of hack/ocp-api-gen does
// that, by regenerating the copies.
func TestUpstreamCopiesSerializeLikeUpstream(t *testing.T) {
	for _, tt := range upstreamCopies {
		t.Run(fmt.Sprintf("When %s is compared with its upstream original, it should have the same fields and JSON tags", tt.name), func(t *testing.T) {
			differences := shapeDifferences(tt.name, tt.local, tt.upstream, map[reflect.Type]bool{})
			if len(differences) > 0 {
				t.Errorf("%s differs from %s:\n%s", tt.local, tt.upstream, strings.Join(differences, "\n"))
			}
		})
	}
}

// shapeDifferences lists where two types would encode differently.
func shapeDifferences(path string, local, upstream reflect.Type, seen map[reflect.Type]bool) []string {
	// Identical types are those both sides take from a shared package.
	if local == upstream || seen[local] {
		return nil
	}
	seen[local] = true
	if local.Kind() != upstream.Kind() {
		return []string{fmt.Sprintf("%s: kind is %s, upstream is %s", path, local.Kind(), upstream.Kind())}
	}
	switch local.Kind() {
	case reflect.Struct:
		var differences []string
		upstreamFields := map[string]reflect.StructField{}
		for i := range upstream.NumField() {
			upstreamFields[upstream.Field(i).Name] = upstream.Field(i)
		}
		for i := range local.NumField() {
			field := local.Field(i)
			fieldPath := path + "." + field.Name
			upstreamField, ok := upstreamFields[field.Name]
			if !ok {
				differences = append(differences, fmt.Sprintf("%s: not in upstream", fieldPath))
				continue
			}
			delete(upstreamFields, field.Name)
			if field.Tag != upstreamField.Tag {
				differences = append(differences, fmt.Sprintf("%s: tag is `%s`, upstream is `%s`", fieldPath, field.Tag, upstreamField.Tag))
			}
			if field.Anonymous != upstreamField.Anonymous {
				differences = append(differences, fmt.Sprintf("%s: embedded is %t, upstream is %t", fieldPath, field.Anonymous, upstreamField.Anonymous))
			}
			differences = append(differences, shapeDifferences(fieldPath, field.Type, upstreamField.Type, seen)...)
		}
		for i := range upstream.NumField() {
			if _, missing := upstreamFields[upstream.Field(i).Name]; missing {
				differences = append(differences, fmt.Sprintf("%s.%s: missing, upstream has it", path, upstream.Field(i).Name))
			}
		}
		return differences
	case reflect.Pointer:
		return shapeDifferences(path, local.Elem(), upstream.Elem(), seen)
	case reflect.Slice:
		return shapeDifferences(path+"[]", local.Elem(), upstream.Elem(), seen)
	case reflect.Array:
		if local.Len() != upstream.Len() {
			return []string{fmt.Sprintf("%s: length is %d, upstream is %d", path, local.Len(), upstream.Len())}
		}
		return shapeDifferences(path+"[]", local.Elem(), upstream.Elem(), seen)
	case reflect.Map:
		return append(shapeDifferences(path+"[key]", local.Key(), upstream.Key(), seen),
			shapeDifferences(path+"[]", local.Elem(), upstream.Elem(), seen)...)
	default:
		// Scalars of the same kind encode the same way.
		return nil
	}
}

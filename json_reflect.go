package securetoken

import (
	"reflect"
	"sort"
	"strconv"
)

func appendReflectJSON(dst []byte, v reflect.Value) ([]byte, error) {
	if !v.IsValid() {
		return append(dst, "null"...), nil
	}
	for v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return append(dst, "null"...), nil
		}
		v = v.Elem()
	}
	switch v.Kind() {
	case reflect.Bool:
		if v.Bool() {
			return append(dst, "true"...), nil
		}
		return append(dst, "false"...), nil
	case reflect.String:
		return appendJSONString(dst, v.String()), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.AppendInt(dst, v.Int(), 10), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return strconv.AppendUint(dst, v.Uint(), 10), nil
	case reflect.Float32:
		return strconv.AppendFloat(dst, v.Float(), 'g', -1, 32), nil
	case reflect.Float64:
		return strconv.AppendFloat(dst, v.Float(), 'g', -1, 64), nil
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.IsNil() {
			return append(dst, "null"...), nil
		}
		// []byte uses the same raw-payload semantics as marshalPayloadAppend.
		if v.Type().Elem().Kind() == reflect.Uint8 {
			if v.Kind() == reflect.Slice {
				return append(dst, v.Bytes()...), nil
			}
			return nil, ErrUnsupportedJSON
		}
		dst = append(dst, '[')
		for i := 0; i < v.Len(); i++ {
			if i > 0 {
				dst = append(dst, ',')
			}
			var err error
			dst, err = appendReflectJSON(dst, v.Index(i))
			if err != nil {
				return dst, err
			}
		}
		return append(dst, ']'), nil
	case reflect.Map:
		if v.IsNil() {
			return append(dst, "null"...), nil
		}
		if v.Type().Key().Kind() != reflect.String {
			return nil, ErrUnsupportedJSON
		}
		keys := v.MapKeys()
		names := make([]string, len(keys))
		for i, k := range keys {
			names[i] = k.String()
		}
		sort.Strings(names)
		dst = append(dst, '{')
		for i, name := range names {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendJSONString(dst, name)
			dst = append(dst, ':')
			var err error
			dst, err = appendReflectJSON(dst, v.MapIndex(reflect.ValueOf(name)))
			if err != nil {
				return dst, err
			}
		}
		return append(dst, '}'), nil
	case reflect.Struct:
		dst = append(dst, '{')
		comma := false
		dst, err := appendReflectObjectFields(dst, v, &comma)
		if err != nil {
			return dst, err
		}
		return append(dst, '}'), nil
	default:
		return nil, ErrUnsupportedJSON
	}
}

func appendReflectObjectFields(dst []byte, v reflect.Value, comma *bool) ([]byte, error) {
	for v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return dst, nil
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return dst, ErrUnsupportedJSON
	}
	t := v.Type()
	for i := 0; i < v.NumField(); i++ {
		f := t.Field(i)
		if f.PkgPath != "" && !f.Anonymous {
			continue
		}
		name, omitEmpty, skip := parseJSONFieldTag(f)
		if skip {
			continue
		}
		fv := v.Field(i)
		if omitEmpty && isReflectEmpty(fv) {
			continue
		}
		if f.Anonymous && name == "" {
			base := fv
			for base.Kind() == reflect.Pointer {
				if base.IsNil() {
					break
				}
				base = base.Elem()
			}
			if base.IsValid() && base.Kind() == reflect.Struct {
				var err error
				dst, err = appendReflectObjectFields(dst, base, comma)
				if err != nil {
					return dst, err
				}
				continue
			}
		}
		if name == "" {
			name = f.Name
		}
		if *comma {
			dst = append(dst, ',')
		} else {
			*comma = true
		}
		dst = appendJSONString(dst, name)
		dst = append(dst, ':')
		var err error
		dst, err = appendReflectJSON(dst, fv)
		if err != nil {
			return dst, err
		}
	}
	return dst, nil
}

func parseJSONFieldTag(f reflect.StructField) (name string, omitEmpty bool, skip bool) {
	tag := f.Tag.Get("json")
	if tag == "-" {
		return "", false, true
	}
	for i := 0; i <= len(tag); i++ {
		if i == len(tag) || tag[i] == ',' {
			name = tag[:i]
			if i < len(tag) {
				for j := i + 1; j <= len(tag); j++ {
					if j == len(tag) || tag[j] == ',' {
						if tag[i+1:j] == "omitempty" {
							omitEmpty = true
						}
						i = j
					}
				}
			}
			return name, omitEmpty, false
		}
	}
	return "", false, false
}

func isReflectEmpty(v reflect.Value) bool {
	for v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer {
		return v.IsNil()
	}
	switch v.Kind() {
	case reflect.Bool:
		return !v.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return v.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return v.Float() == 0
	case reflect.String, reflect.Array, reflect.Slice, reflect.Map:
		return v.Len() == 0
	}
	return false
}

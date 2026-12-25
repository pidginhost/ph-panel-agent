package backend

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/emersion/go-ical"
	wcaldav "github.com/emersion/go-webdav/caldav"
	"github.com/teambition/rrule-go"
)

// go-webdav evaluates a time range by collecting every occurrence of a stored
// rule in memory, and rrule-go loops or panics on some rules. The webmail
// panel applies the same limits to its own queries (matchCalendarObject).
const (
	// maxTimeRange covers a year view with its leading and trailing weeks.
	maxTimeRange = 400 * 24 * time.Hour
	// maxTimeRangeValues caps the dates one object makes a range parse.
	maxTimeRangeValues = 1000
	// maxSeriesAge is just below the 290 years after which rrule-go ends
	// every series. Some clients store a birthday without a year as 1604.
	maxSeriesAge = 290 * 365 * 24 * time.Hour
	// maxTimeRangeWork bounds the time a query spends on ranges. It is
	// checked between objects, each of which can take a fraction of a second.
	maxTimeRangeWork = 2 * time.Second
)

// filterCalendarObjects is wcaldav.Filter with bounded work. An object whose
// time range cannot be evaluated cheaply is returned: clients filter again,
// and leaving it out would hide the event.
func filterCalendarObjects(ctx context.Context, filter wcaldav.CompFilter, objects []wcaldav.CalendarObject) ([]wcaldav.CalendarObject, error) {
	var out []wcaldav.CalendarObject
	deadline := time.Now().Add(maxTimeRangeWork)
	anyTime := calendarRanges(filter, false)
	filter = calendarRanges(filter, true)
	// Match depends only on the calendar bytes. A repeated object should
	// have the same verdict even if the expansion deadline passes between
	// copies. Each resource still contributes its own path to the response.
	results := make(map[string]bool)
	for i := range objects {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		etag := objects[i].ETag
		if matched, seen := results[etag]; seen {
			if matched {
				out = append(out, objects[i])
			}
			continue
		}
		match := anyTime
		recurring, values := 0, 0
		if time.Now().Before(deadline) {
			candidate := filter
			if prepareTimeRange(&candidate, objects[i].Data.Component, &recurring, &values) {
				match = candidate
			}
		}
		ok, err := wcaldav.Match(match, &objects[i])
		if err != nil {
			// A date that does not parse; one event must not fail the query.
			ok, err = wcaldav.Match(anyTime, &objects[i])
		}
		if err != nil {
			return nil, err
		}
		if etag != "" {
			results[etag] = ok
		}
		if ok {
			out = append(out, objects[i])
		}
	}
	return out, nil
}

// prepareTimeRange walks the components wcaldav.Match evaluates a time range
// on. All components of a calendar object share one series (RFC 4791, section
// 4.1), so a second rule is not evaluated.
func prepareTimeRange(filter *wcaldav.CompFilter, comp *ical.Component, recurring, values *int) bool {
	if comp.Name != filter.Name {
		return true
	}
	if !filter.Start.IsZero() {
		*values += 1 + len(comp.Props[ical.PropExceptionDates]) + len(comp.Props[ical.PropRecurrenceDates])
		if *values > maxTimeRangeValues {
			return false
		}
		prop := comp.Props.Get(ical.PropRecurrenceRule)
		// go-webdav only evaluates VEVENT time ranges outside a series,
		// and go-ical ignores explicit dates without a recurrence rule.
		// Keep the component and property filters in both cases.
		if comp.Name != ical.CompEvent || (prop == nil && len(comp.Props[ical.PropRecurrenceDates]) != 0) {
			return false
		}
		event := ical.Event{Component: comp}
		if prop != nil {
			*recurring++
			// wcaldav.Match finds no occurrence in a range without an end.
			if *recurring > 1 || !expandableRule(prop.Value) || filter.End.IsZero() || filter.End.Sub(filter.Start) > maxTimeRange {
				return false
			}
			start, err := comp.Props.DateTime(ical.PropDateTimeStart, filter.Start.Location())
			if err != nil || start.IsZero() || filter.End.Sub(start) > maxSeriesAge {
				return false
			}
			end, err := event.DateTimeEnd(filter.Start.Location())
			if err != nil || end.Before(start) {
				return false
			}
			// go-webdav checks only occurrence starts and includes both
			// endpoints. Include earlier starts that still overlap, and
			// exclude occurrences starting at the end of the range.
			if duration := end.Sub(start); duration > 0 {
				filter.Start = filter.Start.Add(-duration + time.Nanosecond)
			}
			if filter.End.Sub(filter.Start) > maxTimeRange {
				return false
			}
			filter.End = filter.End.Add(-time.Nanosecond)
		} else {
			// go-webdav uses strict inequalities at both boundaries. It
			// misses an event starting on the boundary (including an
			// all-day event) or covering the range up to its exact end.
			start, err := event.DateTimeStart(filter.Start.Location())
			if err != nil || start.Equal(filter.Start) {
				return false
			}
			if start.Before(filter.Start) {
				end, err := event.DateTimeEnd(filter.End.Location())
				if err != nil || end.Equal(filter.End) {
					return false
				}
			}
		}
	}
	// A filter can be shared by multiple objects. Never change the next
	// object's search window, or apply a series window to its overrides.
	filter.Comps = slices.Clone(filter.Comps)
	for i := range filter.Comps {
		childFilter := &filter.Comps[i]
		start, end := childFilter.Start, childFilter.End
		matched := 0
		for _, child := range comp.Children {
			if child.Name != childFilter.Name {
				continue
			}
			matched++
			if !prepareTimeRange(childFilter, child, recurring, values) {
				return false
			}
			if matched > 1 && (childFilter.Start != start || childFilter.End != end) {
				return false
			}
		}
	}
	return true
}

// expandableRule reports whether a rule is cheap enough to expand. It turns
// down rules that repeat within the day more than 24 times, and values that
// make rrule-go loop without end or index out of range.
func expandableRule(rule string) bool {
	if len(rule) > 1024 {
		return false
	}
	opt, err := rrule.StrToROption(strings.TrimSpace(rule))
	if err != nil || opt.Freq > rrule.DAILY || opt.Interval > 10_000 || len(opt.Byeaster) > 0 {
		return false
	}
	if max(1, len(opt.Byhour))*max(1, len(opt.Byminute))*max(1, len(opt.Bysecond)) > 24 {
		return false
	}
	// BYDAY=20MO counts within the year. Within a month five is the most.
	if opt.Freq == rrule.YEARLY && len(opt.Bymonth) == 0 {
		return true
	}
	return !slices.ContainsFunc(opt.Byweekday, func(day rrule.Weekday) bool {
		return day.N() > 5 || day.N() < -5
	})
}

// calendarRanges clones the query for go-webdav, with or without date
// filtering. It treats a missing start as no filter at all, even if an end
// was given. Use a start before the first possible four-digit year instead.
func calendarRanges(filter wcaldav.CompFilter, enabled bool) wcaldav.CompFilter {
	earliest := time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC)
	if !enabled {
		filter.Start, filter.End = time.Time{}, time.Time{}
	} else if filter.Start.IsZero() && !filter.End.IsZero() {
		filter.Start = earliest
	}
	filter.Comps = slices.Clone(filter.Comps)
	for i := range filter.Comps {
		filter.Comps[i] = calendarRanges(filter.Comps[i], enabled)
	}
	filter.Props = slices.Clone(filter.Props)
	for i := range filter.Props {
		prop := &filter.Props[i]
		switch {
		case !enabled:
			prop.Start, prop.End = time.Time{}, time.Time{}
		case !prop.Start.IsZero():
			// go-webdav uses After for property values. CalDAV includes
			// the lower bound and excludes the upper bound.
			prop.Start = prop.Start.Add(-time.Nanosecond)
		case !prop.End.IsZero():
			prop.Start = earliest
		}
	}
	return filter
}

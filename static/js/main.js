// main.js - Simple client-side JavaScript for MediFind
// Handles user geolocation, reverse geocoding, flash message dismissals, and delivery address toggle.

// 1. Reusable helper: Convert coordinates to place name using OpenStreetMap Nominatim
function getCityName(lat, lon) {
  var url = "https://nominatim.openstreetmap.org/reverse?format=json&lat=" +
    encodeURIComponent(lat) + "&lon=" + encodeURIComponent(lon) +
    "&zoom=10&addressdetails=1&accept-language=en";

  return fetch(url, { headers: { "Accept": "application/json" } })
    .then(function (res) {
      if (!res.ok) {
        throw new Error("Geocoding network error");
      }
      return res.json();
    })
    .then(function (data) {
      if (!data || !data.address) return null;
      var addr = data.address;
      // Pick locality in priority order: city, town, village, suburb, county
      var locality = addr.city || addr.town || addr.village || addr.suburb || addr.county || "";
      var state = addr.state || "";

      if (locality && state) {
        return "Location: " + locality + ", " + state;
      } else if (locality) {
        return "Location: " + locality;
      } else if (state) {
        return "Location: " + state;
      }
      return null;
    })
    .catch(function (err) {
      return null;
    });
}

// 2. Geolocation Helper: Detect position, store coordinates internally, and display place name
function getUserLocation(latInputId, lngInputId, statusElementId, submitFormId) {
  var statusEl = document.getElementById(statusElementId);
  if (statusEl) {
    statusEl.innerText = "Detecting your location...";
    statusEl.style.display = "inline";
    statusEl.style.color = "var(--primary)";
  }

  if (!navigator.geolocation) {
    if (statusEl) {
      statusEl.innerText = "Geolocation is not supported by your browser.";
      statusEl.style.color = "#b91c1c";
    }
    return;
  }

  navigator.geolocation.getCurrentPosition(
    function (position) {
      var lat = position.coords.latitude;
      var lng = position.coords.longitude;

      var latInput = document.getElementById(latInputId);
      var lngInput = document.getElementById(lngInputId);

      // Keep coordinates stored internally in hidden fields
      if (latInput) latInput.value = lat;
      if (lngInput) lngInput.value = lng;

      // Save coordinates in sessionStorage for the session
      sessionStorage.setItem("medifind_lat", lat);
      sessionStorage.setItem("medifind_lng", lng);

      // Reverse geocode to show friendly place name (no coordinates displayed)
      getCityName(lat, lng).then(function (placeName) {
        var displayText = placeName || "Location detected";
        if (statusEl) {
          statusEl.innerText = displayText;
          statusEl.style.color = "#0f766e";
        }
        // Save the place name in sessionStorage
        sessionStorage.setItem("medifind_city", displayText);

        // If form submission is requested, submit now
        if (submitFormId) {
          var form = document.getElementById(submitFormId);
          if (form) form.submit();
        }
      });
    },
    function (error) {
      if (statusEl) {
        statusEl.innerText = "Location permission denied. Please allow location access.";
        statusEl.style.color = "#b91c1c";
      }
    },
    { timeout: 10000 }
  );
}

// 3. Delivery address toggle: shows address input only when home delivery is chosen
function toggleDeliveryAddress(selectElementId, addressContainerId) {
  var selectEl = document.getElementById(selectElementId);
  var container = document.getElementById(addressContainerId);
  if (!selectEl || !container) return;

  if (selectEl.value === "delivery") {
    container.style.display = "block";
    var addressInput = container.querySelector("input, textarea");
    if (addressInput) addressInput.required = true;
  } else {
    container.style.display = "none";
    var addressInput = container.querySelector("input, textarea");
    if (addressInput) addressInput.required = false;
  }
}

// 4. Page initialization: restore saved location and bind close buttons
document.addEventListener("DOMContentLoaded", function () {
  // Flash message dismiss button
  var closeButtons = document.querySelectorAll(".flash-close");
  closeButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var parent = btn.closest(".flash-message");
      if (parent) {
        parent.style.display = "none";
      }
    });
  });

  // Restore saved location name across page reloads in the same session
  var savedCity = sessionStorage.getItem("medifind_city");
  var savedLat = sessionStorage.getItem("medifind_lat");
  var savedLng = sessionStorage.getItem("medifind_lng");

  if (savedCity) {
    var locStatus = document.getElementById("loc-status");
    if (locStatus) {
      locStatus.innerText = savedCity;
      locStatus.style.color = "#0f766e";
    }
    var searchLoc = document.getElementById("search-location-name");
    if (searchLoc) {
      searchLoc.innerText = savedCity;
    }
    var geoStatus = document.getElementById("geo-status");
    if (geoStatus && !geoStatus.innerText) {
      geoStatus.innerText = savedCity;
      geoStatus.style.color = "#0f766e";
    }
  }

  // Restore internal coordinates if present in session
  if (savedLat && savedLng) {
    var userLat = document.getElementById("user-lat");
    var userLng = document.getElementById("user-lng");
    if (userLat && (!userLat.value || userLat.value === "0.0" || userLat.value === "0")) {
      userLat.value = savedLat;
    }
    if (userLng && (!userLng.value || userLng.value === "0.0" || userLng.value === "0")) {
      userLng.value = savedLng;
    }
    var formLat = document.getElementById("lat");
    var formLng = document.getElementById("lng");
    if (formLat && (!formLat.value || formLat.value === "0.0")) {
      formLat.value = savedLat;
    }
    if (formLng && (!formLng.value || formLng.value === "0.0")) {
      formLng.value = savedLng;
    }
  }
});

// 5. Copy phone number to clipboard with short "Copied" feedback
function copyPhoneNumber(btn, number) {
  if (!number) return;
  var origText = btn.innerText;

  function showSuccess() {
    btn.innerText = "Copied";
    setTimeout(function () {
      btn.innerText = origText;
    }, 2000);
  }

  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(number).then(showSuccess).catch(function () {
      fallbackCopy(number, showSuccess);
    });
  } else {
    fallbackCopy(number, showSuccess);
  }
}

function fallbackCopy(text, callback) {
  var ta = document.createElement("textarea");
  ta.value = text;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  try {
    document.execCommand("copy");
    if (callback) callback();
  } catch (e) {}
  document.body.removeChild(ta);
}

// 6. Double click prevention: disable submit button and display Please wait...
document.addEventListener("submit", function (e) {
  var form = e.target;
  if (!form) return;
  if (form.dataset.submitting === "true") {
    e.preventDefault();
    return false;
  }
  var submitBtn = form.querySelector('button[type="submit"], input[type="submit"]');
  if (submitBtn) {
    form.dataset.submitting = "true";
    setTimeout(function () {
      submitBtn.disabled = true;
      if (submitBtn.tagName === "BUTTON") {
        submitBtn.innerText = "Please wait...";
      } else {
        submitBtn.value = "Please wait...";
      }
    }, 10);
  }
});


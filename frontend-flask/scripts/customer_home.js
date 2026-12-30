    const pageConfig = document.getElementById('customer-page-config').dataset;
let currentAlertData = {};
    let currentVendorId = "";
    let currentRating = 0;

    document.addEventListener('click', function(event) {
      const control = event.target.closest('[data-action], .rating-btn');
      if (!control) return;

      if (control.classList.contains('rating-btn')) {
        setRating(Number(control.dataset.rating));
        return;
      }

      switch (control.dataset.action) {
        case 'dismiss-alert':
          dismissAlert();
          break;
        case 'wait-for-vendor':
          waitForVendor();
          break;
        case 'close-vendor-modal':
          closeVendorModal();
          break;
        case 'submit-rating':
          submitRating();
          break;
        case 'show-vendor-items':
          showVendorItemsClick(control);
          break;
      }
    });

    // Vendor Items Modal Functions
    function showVendorItemsClick(element) {
      const vendorData = element.closest('.vendor-card').querySelector('.vendor-data');
      const vendorId = vendorData.getAttribute('data-vendor-id');
      const vendorName = vendorData.getAttribute('data-vendor-name');
      const vendorPhone = vendorData.getAttribute('data-vendor-phone');
      const vendorCity = vendorData.getAttribute('data-vendor-city');
      const vendorItemsJson = vendorData.getAttribute('data-vendor-items').replace(/&quot;/g, '"');
      
      try {
        const items = JSON.parse(vendorItemsJson);
        showVendorItems(vendorId, vendorName, vendorPhone, vendorCity, items);
      } catch(e) {
        console.error('Error parsing vendor items:', e);
      }
    }

    function showVendorItems(vendorId, vendorName, vendorPhone, vendorCity, items) {
      currentVendorId = vendorId;
      currentRating = 0;
      document.getElementById('modal-vendor-name').textContent = vendorName;
      document.getElementById('modal-phone-text').textContent = vendorPhone;
      document.getElementById('modal-city-text').textContent = vendorCity;
      document.getElementById('modal-vendor-id').value = vendorId;
      document.getElementById('review-text').value = '';
      
      // Load vendor rating
      fetch(`/get_vendor_rating/${vendorId}`)
        .then(response => response.json())
        .then(data => {
          const avgRating = data.average_rating || 0;
          const totalRatings = data.total_ratings || 0;
          const stars = '⭐'.repeat(Math.floor(avgRating));
          document.getElementById('modal-rating-text').textContent = `${stars} ${avgRating.toFixed(1)} (${totalRatings} reviews)`;
        })
        .catch(error => console.error('Error loading rating:', error));
      
      const itemsContainer = document.getElementById('modal-items-container');
      itemsContainer.innerHTML = '';
      
      if (items && items.length > 0) {
        items.forEach(item => {
          const itemDiv = document.createElement('div');
          itemDiv.style.cssText = 'border: 1px solid #ddd; border-radius: 8px; padding: 12px; text-align: center; background: #fafafa; transition: transform 0.2s; display: flex; flex-direction: column;';
          itemDiv.onmouseover = () => itemDiv.style.transform = 'scale(1.05)';
          itemDiv.onmouseout = () => itemDiv.style.transform = 'scale(1)';
          
          const photoPath = item.photo.startsWith('/') ? item.photo : '/' + item.photo;
          const displayName = item.display_name || item.name;
          itemDiv.innerHTML = `
            <img src="${photoPath}" alt="${displayName}" style="width: 100%; height: 180px; object-fit: cover; border-radius: 6px; margin-bottom: 8px;">
            <h4 style="margin: 8px 0 4px; font-size: 13px; color: #333;">${displayName}</h4>
            <p style="margin: 0; font-size: 14px; font-weight: bold; color: #238915;">₹ ${item.price}</p>
          `;
          itemsContainer.appendChild(itemDiv);
        });
      } else {
        itemsContainer.textContent = pageConfig.noItems;
      }
      
      document.getElementById('vendor-items-modal').style.display = 'block';
    }

    function closeVendorModal() {
      document.getElementById('vendor-items-modal').style.display = 'none';
    }

    // Rating System
    function setRating(rating) {
      currentRating = rating;
      document.querySelectorAll('.rating-btn').forEach((btn, idx) => {
        const btnRating = parseInt(btn.getAttribute('data-rating'));
        if (btnRating <= rating) {
          btn.style.color = '#FFD700';
          btn.style.borderColor = '#FFD700';
          btn.style.background = '#FFFAF0';
        } else {
          btn.style.color = '#999';
          btn.style.borderColor = '#ddd';
          btn.style.background = 'white';
        }
      });
    }

    function submitRating() {
      if (currentRating === 0) {
        alert(pageConfig.selectRating);
        return;
      }
      
      const review = document.getElementById('review-text').value;
      const vendorId = document.getElementById('modal-vendor-id').value;
      
      fetch('/submit_rating', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          vendor_id: vendorId,
          rating: currentRating,
          review: review
        })
      })
      .then(response => response.json())
        .then(data => {
        if (data.error) {
          alert('Error: ' + data.error);
        } else {
          alert('\u2713 ' + pageConfig.ratingSuccess);
          currentRating = 0;
          document.getElementById('review-text').value = '';
          // Reset rating buttons
          document.querySelectorAll('.rating-btn').forEach(btn => {
            btn.style.color = '#999';
            btn.style.borderColor = '#ddd';
            btn.style.background = 'white';
          });
          // Close the vendor modal to minimize the rating view
          closeVendorModal();

          // Optionally refresh the displayed rating for this vendor card
          try {
            const vendorId = document.getElementById('modal-vendor-id').value;
            fetch(`/get_vendor_rating/${vendorId}`)
              .then(r => r.json())
              .then(d => {
                const avg = d.average_rating || 0;
                const total = d.total_ratings || 0;
                const stars = '⭐'.repeat(Math.floor(avg));
                const vendorRatingElem = document.getElementById(`vendor-rating-${vendorId}`);
                if (vendorRatingElem) vendorRatingElem.textContent = `${stars} ${avg.toFixed(1)} (${total} reviews)`;
              }).catch(()=>{});
          } catch(e) {}
        }
      })
      .catch(error => {
        console.error('Error submitting rating:', error);
        alert('Error submitting rating');
      });
    }

    function contactVendorFromModal() {
      closeVendorModal();
      alert(pageConfig.contactingVendor);
    }

    // WebSocket Connection - Register customer on connect
    if (typeof io === 'function') {
      try {
        const socket = io();
        const customerId = pageConfig.customerId;

        socket.on('connect', function() {
          console.log('✓ Connected to server');
          if (customerId) {
            socket.emit('register_user', {user_id: customerId});
            console.log('✓ Customer registered:', customerId);
          }
        });

        socket.on('new_alert', function(data) {
          console.log('✓ New alert received:', data);
          currentAlertData = data;
          showNotification(data);
        });
      } catch (error) {
        console.error('Error connecting customer socket:', error);
      }
    } else {
      console.warn('Socket.IO client unavailable; live vendor alerts are disabled');
    }
    
    function showNotification(data) {
      const popup = document.getElementById('notification-popup');
      document.getElementById('alert-vendor').textContent = data.vendor_name;
      document.getElementById('alert-message').textContent = `📍 ${data.locality}, ${data.city}`;
      
      // Handle vendor_items - could be array or string
      let itemsText = '';
      if (Array.isArray(data.vendor_items)) {
        itemsText = data.vendor_items.join(', ');
      } else if (data.vendor_items) {
        itemsText = data.vendor_items;
      } else {
        itemsText = pageConfig.noItems;
      }
      document.getElementById('alert-items').textContent = `📦 Items: ${itemsText}`;
      document.getElementById('phone-number').textContent = data.vendor_phone;
      
      console.log('Alert data:', data);
      popup.style.display = 'block';
    }
    
    function dismissAlert() {
      const popup = document.getElementById('notification-popup');
      popup.style.display = 'none';
      
      fetch('/dismiss_alert', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          alert_id: currentAlertData.alert_id
        })
      })
      .then(response => response.json())
        .then(data => {
        console.log('✓ Alert dismissed:', data);
        alert(pageConfig.alertDismissed);
      })
      .catch(error => console.error('Error dismissing alert:', error));
    }
    
    function waitForVendor() {
      const popup = document.getElementById('notification-popup');
      popup.style.display = 'none';
      
      console.log('Sending wait notification:', {
        alert_id: currentAlertData.alert_id,
        vendor_id: currentAlertData.vendor_id
      });
      
      fetch('/customer_wait', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          alert_id: currentAlertData.alert_id,
          vendor_id: currentAlertData.vendor_id
        })
      })
      .then(response => {
        if (!response.ok) {
          throw new Error(`HTTP error! status: ${response.status}`);
        }
        return response.json();
      })
      .then(data => {
        console.log('✓ Vendor notified:', data);
        alert(pageConfig.vendorNotified);
      })
      .catch(error => console.error('Error notifying vendor:', error));
    }
    
    function closeNotification() {
      document.getElementById('notification-popup').style.display = 'none';
    }
    
    function viewAlerts() {
      window.location.href = pageConfig.getAlertsUrl;
    }
    
    function contactVendor(vendorId, vendorName) {
      alert(pageConfig.contactingVendor + ' ' + vendorName);
    }

    // Load vendor ratings on page load
    document.addEventListener('DOMContentLoaded', function() {
      const vendorCards = document.querySelectorAll('.vendor-card');
      vendorCards.forEach(card => {
        const vendorData = card.querySelector('.vendor-data');
        const vendorId = vendorData.getAttribute('data-vendor-id');
        loadVendorRating(vendorId);
      });
    });

    function loadVendorRating(vendorId) {
      fetch(`/get_vendor_rating/${vendorId}`)
        .then(response => response.json())
        .then(data => {
          const ratingDiv = document.getElementById(`vendor-rating-${vendorId}`);
          const avgRating = data.average_rating || 0;
          const totalRatings = data.total_ratings || 0;
          
          if (totalRatings === 0) {
            ratingDiv.textContent = '⭐ No ratings yet';
            ratingDiv.style.color = '#999';
          } else {
            const stars = '⭐'.repeat(Math.floor(avgRating));
            ratingDiv.innerHTML = `${stars} <strong>${avgRating.toFixed(1)}</strong> (${totalRatings} ${totalRatings === 1 ? 'review' : 'reviews'})`;
            ratingDiv.style.color = '#FFD700';
          }
        })
        .catch(error => {
          console.error('Error loading rating:', error);
          document.getElementById(`vendor-rating-${vendorId}`).textContent = '⭐ Rating unavailable';
        });
    }

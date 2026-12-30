const pageConfig = document.getElementById('vendor-page-config').dataset;

document.addEventListener('click', function(event) {
  const control = event.target.closest('[data-action]');
  if (!control) return;

  switch (control.dataset.action) {
    case 'toggle-dropdown':
      toggleDropdown();
      break;
    case 'toggle-compact-menu':
      toggleCompactMenu();
      break;
    case 'send-alert':
      sendAlert(control.dataset.locality, control.dataset.area, control.dataset.city);
      break;
    case 'close-customer-wait':
      closeCustomerWaitPopup();
      break;
    case 'open-add-item':
      openAddItemModal();
      break;
    case 'close-add-item':
      closeAddItemModal();
      break;
    case 'close-edit-item':
      closeEditModal();
      break;
    case 'edit-item':
      editItem(control);
      break;
    case 'delete-item':
      deleteItem(control.dataset.itemId, control.dataset.itemName);
      break;
  }
});

document.getElementById('add-item-form').addEventListener('submit', submitAddItemForm);
document.getElementById('edit-item-form').addEventListener('submit', submitEditForm);

function toggleDropdown() {
        const dropdown = document.getElementById('dropdown-menu');
        dropdown.classList.toggle('show');
      }

      function toggleCompactMenu() {
        const menu = document.getElementById('compact-menu-menu');
        if (!menu) return;
        menu.style.display = menu.style.display === 'block' ? 'none' : 'block';
      }

      // Close dropdowns when clicking outside
      document.addEventListener('click', function(event) {
        const dropdown = document.getElementById('dropdown-menu');
        if (!event.target.closest('.locations-dropdown')) {
          if (dropdown) dropdown.classList.remove('show');
        }
        const compactMenu = document.getElementById('compact-menu-menu');
        if (!event.target.closest('.compact-menu')) {
          if (compactMenu) compactMenu.style.display = 'none';
        }
      });

    function editItem(button) {
      // Get the item data from the item card
      const itemCard = button.closest('.item-card');
      const itemId = button.dataset.itemId;
      const itemName = itemCard.querySelector('.item-name').textContent;
      const itemPrice = itemCard.querySelector('.item-desc').textContent.replace('₹ ', '').trim();
      const photoImg = itemCard.querySelector('.item-icon img');
      const photoSrc = photoImg ? photoImg.getAttribute('src') : '';
      
      // Populate the edit form
      document.getElementById('edit-item-id').value = itemId;
      document.getElementById('edit-item-name').value = itemName;
      document.getElementById('edit-item-price').value = itemPrice;
      
      // Show photo preview if exists
      if (photoSrc) {
        const photoPreview = document.getElementById('edit-item-photo-preview');
        photoPreview.src = photoSrc;
        photoPreview.style.display = 'block';
        document.getElementById('edit-item-no-photo').style.display = 'none';
      }
      
      // Open modal
      document.getElementById('edit-item-modal').style.display = 'block';
    }

    function deleteItem(itemId, itemName) {
      if (!confirm(`Are you sure you want to delete "${itemName}"? This action cannot be undone.`)) {
        return;
      }
      
      fetch('/delete_item', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ item_id: itemId })
      })
      .then(response => response.json())
      .then(data => {
        if (data.success) {
          alert('Item deleted successfully!');
          location.reload();
        } else {
          alert('Error: ' + data.message);
        }
      })
      .catch(error => {
        console.error('Error:', error);
        alert('Error deleting item');
      });
    }


    function closeEditModal() {
      document.getElementById('edit-item-modal').style.display = 'none';
      document.getElementById('edit-item-form').reset();
      document.getElementById('edit-item-photo-preview').style.display = 'none';
      document.getElementById('edit-item-no-photo').style.display = 'block';
    }

    function submitEditForm(event) {
      event.preventDefault();
      const itemId = document.getElementById('edit-item-id').value;
      const itemName = document.getElementById('edit-item-name').value;
      const itemPrice = document.getElementById('edit-item-price').value;
      const photoFile = document.getElementById('edit-item-photo').files[0];
      
      const formData = new FormData();
      formData.append('item_id', itemId);
      formData.append('item_name', itemName);
      formData.append('item_price', itemPrice);
      if (photoFile) {
        formData.append('item_photo', photoFile);
      }
      
      fetch('/edit_item', {
        method: 'POST',
        body: formData
      })
      .then(response => response.json())
      .then(data => {
        if (data.success) {
          alert('Item updated successfully!');
          closeEditModal();
          location.reload();
        } else {
          alert('Error: ' + data.message);
        }
      })
      .catch(error => {
        console.error('Error:', error);
        alert('Error updating item');
      });
    }

    // Close modal when clicking outside
    document.getElementById('edit-item-modal').addEventListener('click', function(event) {
      if (event.target === this) {
        closeEditModal();
      }
    });

    // Handle photo file input change
    document.getElementById('edit-item-photo').addEventListener('change', function(event) {
      const file = event.target.files[0];
      if (file) {
        const reader = new FileReader();
        reader.onload = function(e) {
          const photoPreview = document.getElementById('edit-item-photo-preview');
          photoPreview.src = e.target.result;
          photoPreview.style.display = 'block';
          document.getElementById('edit-item-no-photo').style.display = 'none';
        };
        reader.readAsDataURL(file);
      }
    });

    // Add Item Modal Functions
    function openAddItemModal() {
      document.getElementById('add-item-modal').style.display = 'block';
    }

    function closeAddItemModal() {
      document.getElementById('add-item-modal').style.display = 'none';
      document.getElementById('add-item-form').reset();
      document.getElementById('add-item-photo-preview').style.display = 'none';
      document.getElementById('add-item-no-photo').style.display = 'block';
    }

    function submitAddItemForm(event) {
      event.preventDefault();
      const itemName = document.getElementById('add-item-name').value;
      const itemPrice = document.getElementById('add-item-price').value;
      const photoFile = document.getElementById('add-item-photo').files[0];
      
      if (!photoFile) {
        alert('Please select a photo');
        return;
      }
      
      const formData = new FormData();
      formData.append('item_name', itemName);
      formData.append('item_price', itemPrice);
      formData.append('item_photo', photoFile);
      
      fetch('/add_item_loggedin', {
        method: 'POST',
        body: formData
      })
      .then(response => response.json())
      .then(data => {
        if (data.success) {
          alert('Item added successfully!');
          closeAddItemModal();
          location.reload();
        } else {
          alert('Error: ' + data.message);
        }
      })
      .catch(error => {
        console.error('Error:', error);
        alert('Error adding item');
      });
    }

    // Close modals when clicking outside
    document.getElementById('add-item-modal').addEventListener('click', function(event) {
      if (event.target === this) {
        closeAddItemModal();
      }
    });

    // Handle add item photo file input change
    document.getElementById('add-item-photo').addEventListener('change', function(event) {
      const file = event.target.files[0];
      if (file) {
        const reader = new FileReader();
        reader.onload = function(e) {
          const photoPreview = document.getElementById('add-item-photo-preview');
          photoPreview.src = e.target.result;
          photoPreview.style.display = 'block';
          document.getElementById('add-item-no-photo').style.display = 'none';
        };
        reader.readAsDataURL(file);
      }
    });

    // WebSocket for vendor wait notifications
    if (typeof io === 'function') {
      const socket = io();

      socket.on('connect', function() {
        console.log('✓ Vendor socket connected with ID:', socket.id);
        const vendorId = pageConfig.userId;
        if (vendorId) {
          console.log('Registering vendor with user_id:', vendorId);
          socket.emit('register_user', {user_id: vendorId});
          console.log('✓ Vendor registered:', vendorId);
        } else {
          console.error('✗ Vendor user_id not found in session');
        }
      });

      socket.on('customer_wait', function(data) {
        console.log('✓ Customer wait notification:', data);
        showCustomerWaitPopup(data);
      });

      socket.on('disconnect', function() {
        console.log('✗ Vendor socket disconnected');
      });
    } else {
      console.warn('Socket.IO client unavailable; live customer-wait alerts are disabled');
    }
    
    function showCustomerWaitPopup(data) {
      const popup = document.getElementById('customer-wait-popup');
      document.getElementById('customer-name-title').textContent = `⏰ ${data.customer_name}`;
      document.getElementById('customer-phone-display').innerHTML = `<i class="fa-solid fa-phone"></i> <span>${data.customer_phone}</span>`;
      document.getElementById('customer-message').textContent = data.message;
      
      popup.style.display = 'block';
      playNotificationSound();
    }
    
    function closeCustomerWaitPopup() {
      document.getElementById('customer-wait-popup').style.display = 'none';
    }
    
    
    function playNotificationSound() {
      // Simple beep using Web Audio API
      try {
        const audioContext = new (window.AudioContext || window.webkitAudioContext)();
        const oscillator = audioContext.createOscillator();
        const gainNode = audioContext.createGain();
        
        oscillator.connect(gainNode);
        gainNode.connect(audioContext.destination);
        
        oscillator.frequency.value = 800;
        oscillator.type = 'sine';
        
        gainNode.gain.setValueAtTime(0.3, audioContext.currentTime);
        gainNode.gain.exponentialRampToValueAtTime(0.01, audioContext.currentTime + 0.5);
        
        oscillator.start(audioContext.currentTime);
        oscillator.stop(audioContext.currentTime + 0.5);
      } catch(e) {
        console.log('Could not play sound:', e);
      }
    }

    function sendAlert(locality, area, city) {
      const formData = new FormData();
      formData.append('locality', locality);
      formData.append('area', area);
      formData.append('city', city);
      
      fetch('/send_alert', {
        method: 'POST',
        body: formData
      })
      .then(response => response.json())
      .then(data => {
        alert(data.message);
        console.log(data);
      })
      .catch(error => console.error('Error:', error));
    }

// Localized messages used by ratings UI (fallback to literal Hindi when current_lang == 'hi')
    const TXT_NO_REVIEWS = pageConfig.noReviews;
    const TXT_NO_REVIEWS_GREAT = pageConfig.noReviewsGreat;
    const TXT_REVIEW = pageConfig.review;
    const TXT_REVIEWS = pageConfig.reviews;
    const TXT_NO_COMMENT = pageConfig.noComment;
    const TXT_RATINGS_UNAVAILABLE = pageConfig.ratingsUnavailable;

    // Load vendor ratings on page load
    document.addEventListener('DOMContentLoaded', function() {
      loadVendorRatingsDisplay();
      // Refresh ratings every 30 seconds
      setInterval(loadVendorRatingsDisplay, 30000);
    });

    function loadVendorRatingsDisplay() {
      // Get vendor ID from template variable
      const vendorId = pageConfig.vendorId;
      if (!vendorId) {
        console.error('Vendor ID not found');
        document.getElementById('total-ratings').textContent = TXT_RATINGS_UNAVAILABLE;
        document.getElementById('reviews-container').textContent = TXT_RATINGS_UNAVAILABLE;
        return;
      }
      
      // Fetch ratings for this vendor
      fetch(`/get_vendor_rating/${vendorId}`)
        .then(response => {
          if (!response.ok) {
            throw new Error(`HTTP ${response.status}`);
          }
          return response.json();
        })
        .then(data => {
          if (!data || data.error) {
            throw new Error(data && data.error ? data.error : 'Empty ratings response');
          }
          
          const avgRating = data.average_rating || 0;
          const totalRatings = data.total_ratings || 0;
          const reviews = data.reviews || [];
          
          // Update average rating display
          if (totalRatings === 0) {
            document.getElementById('average-rating').textContent = '-';
            document.getElementById('total-ratings').textContent = TXT_NO_REVIEWS;
          } else {
            const stars = '⭐'.repeat(Math.floor(avgRating));
            document.getElementById('average-rating').innerHTML = `${stars} <span style="font-size: 24px; color: #238915;">${avgRating.toFixed(1)}</span>`;
            document.getElementById('total-ratings').textContent = `${totalRatings} ${totalRatings === 1 ? TXT_REVIEW : TXT_REVIEWS}`;
          }
          
          // Update reviews list
          const reviewsContainer = document.getElementById('reviews-container');
          if (reviews.length === 0) {
            reviewsContainer.innerHTML = `<p style="text-align: center; color: #999; padding: 20px;">${TXT_NO_REVIEWS_GREAT}</p>`;
          } else {
            reviewsContainer.innerHTML = reviews.map(review => `
              <div style="background: white; padding: 12px; margin-bottom: 10px; border-radius: 6px; border-left: 3px solid #FFD700;">
                <p style="margin: 0 0 5px 0; font-weight: bold; color: #333;">${review.customer_name}</p>
                <p style="margin: 0 0 8px 0; color: #FFD700;">${'⭐'.repeat(review.rating)}</p>
                <p style="margin: 0; color: #666; font-size: 13px;">${review.review || `<em>${TXT_NO_COMMENT}</em>`}</p>
              </div>
            `).join('');
          }
        })
        .catch(error => {
          console.error('Error loading ratings:', error);
          document.getElementById('average-rating').textContent = '-';
          document.getElementById('total-ratings').textContent = TXT_RATINGS_UNAVAILABLE;
          document.getElementById('reviews-container').textContent = TXT_RATINGS_UNAVAILABLE;
        });
    }
